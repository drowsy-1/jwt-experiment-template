// =============================================================================
// GOOGLE OAUTH CALLBACK ENDPOINT
// =============================================================================
//
// This endpoint handles the redirect from Google after user authentication.
//
// THE FLOW:
// 1. User logs into Google and grants permission
// 2. Google redirects to this URL with:
//    - code: Authorization code (exchange this for tokens)
//    - state: The CSRF token we sent earlier
// 3. We verify the state matches our cookie
// 4. We exchange the code for tokens (includes user info)
// 5. We extract user info from the ID token
// 6. We create our own JWT and set it as a cookie
// 7. We redirect to the home page
//
// =============================================================================

import { NextRequest, NextResponse } from "next/server";
import { cookies } from "next/headers";
import { exchangeCodeForTokens, decodeIdToken } from "@/lib/google-oauth";
import { createToken, setAuthCookie } from "@/lib/auth";

// =============================================================================
// GET /api/auth/google/callback
// =============================================================================

export async function GET(request: NextRequest) {
  try {
    // -------------------------------------------------------------------------
    // STEP 1: Extract query parameters
    // -------------------------------------------------------------------------
    // Google sends:
    // - code: The authorization code to exchange for tokens
    // - state: The CSRF token we sent (for verification)
    // - error: Present if something went wrong (user denied, etc.)
    const searchParams = request.nextUrl.searchParams;
    const code = searchParams.get("code");
    const state = searchParams.get("state");
    const error = searchParams.get("error");

    // Handle errors from Google (e.g., user denied access)
    if (error) {
      console.error("Google OAuth error:", error);
      return NextResponse.redirect(
        new URL("/login?error=google_denied", request.url)
      );
    }

    // Verify we received the authorization code
    if (!code) {
      console.error("No authorization code received");
      return NextResponse.redirect(
        new URL("/login?error=no_code", request.url)
      );
    }

    // -------------------------------------------------------------------------
    // STEP 2: Verify CSRF state
    // -------------------------------------------------------------------------
    // Get the state we stored in the cookie when starting the OAuth flow.
    // Compare it to the state Google sent back.
    // If they don't match, this could be a CSRF attack!
    const cookieStore = await cookies();
    const storedState = cookieStore.get("oauth_state")?.value;

    if (!storedState || storedState !== state) {
      console.error("State mismatch - possible CSRF attack");
      console.error("Stored:", storedState, "Received:", state);
      return NextResponse.redirect(
        new URL("/login?error=state_mismatch", request.url)
      );
    }

    // Clear the state cookie - it's single-use
    cookieStore.delete("oauth_state");

    // -------------------------------------------------------------------------
    // STEP 3: Exchange code for tokens
    // -------------------------------------------------------------------------
    // The authorization code is a one-time-use credential.
    // We exchange it for:
    // - access_token: For calling Google APIs (we don't need this)
    // - id_token: JWT containing user info (this is what we want!)
    // - refresh_token: For getting new tokens later (we don't need this)
    const tokens = await exchangeCodeForTokens(code);

    // -------------------------------------------------------------------------
    // STEP 4: Extract user info from ID token
    // -------------------------------------------------------------------------
    // The id_token is a JWT signed by Google containing user claims.
    // We decode it to get the user's email and name.
    const googleUser = decodeIdToken(tokens.id_token);

    // Verify email is present (required for our app)
    if (!googleUser.email) {
      console.error("No email in Google ID token");
      return NextResponse.redirect(
        new URL("/login?error=no_email", request.url)
      );
    }

    // -------------------------------------------------------------------------
    // STEP 5: Create our own JWT
    // -------------------------------------------------------------------------
    // Now we create OUR OWN JWT for the user.
    // WHY NOT USE GOOGLE'S ID TOKEN?
    // 1. It expires quickly (usually 1 hour)
    // 2. We want control over the claims and expiration
    // 3. We might have users from other providers (email/name form)
    // 4. Our JWT is simpler and contains only what we need
    const token = await createToken({
      email: googleUser.email,
      name: googleUser.name || googleUser.email.split("@")[0], // Fallback to email prefix
    });

    // -------------------------------------------------------------------------
    // STEP 6: Set auth cookie
    // -------------------------------------------------------------------------
    // Store our JWT in an HTTP-only cookie.
    // This cookie will be sent with every request to our server.
    await setAuthCookie(token);

    // -------------------------------------------------------------------------
    // STEP 7: Redirect to home page
    // -------------------------------------------------------------------------
    // User is now authenticated! Send them to the main site.
    return NextResponse.redirect(new URL("/", request.url));
  } catch (error) {
    // Log the full error for debugging
    console.error("Google OAuth callback error:", error);

    // Redirect to login with a generic error
    // Don't expose internal error details to the user
    return NextResponse.redirect(
      new URL("/login?error=callback_failed", request.url)
    );
  }
}
