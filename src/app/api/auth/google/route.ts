// =============================================================================
// GOOGLE OAUTH INITIATION ENDPOINT
// =============================================================================
//
// This endpoint starts the Google OAuth flow.
//
// WHAT IT DOES:
// 1. Generate a random "state" string for CSRF protection
// 2. Store the state in a cookie
// 3. Generate the Google OAuth URL with the state
// 4. Return the URL for the frontend to redirect to
//
// WHY NOT REDIRECT DIRECTLY?
// We could redirect (return NextResponse.redirect(url)), but returning
// JSON gives the frontend more control over when/how to redirect.
//
// =============================================================================

import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { generateGoogleAuthUrl, generateState } from "@/lib/google-oauth";

// =============================================================================
// GET /api/auth/google
// =============================================================================

export async function GET() {
  try {
    // -------------------------------------------------------------------------
    // STEP 1: Generate CSRF protection state
    // -------------------------------------------------------------------------
    // This random string prevents Cross-Site Request Forgery attacks.
    // We store it in a cookie and include it in the OAuth URL.
    // When Google redirects back, we verify the state matches.
    const state = generateState();

    // -------------------------------------------------------------------------
    // STEP 2: Store state in a cookie
    // -------------------------------------------------------------------------
    // httpOnly: JavaScript can't read it (security)
    // secure: Only sent over HTTPS (in production)
    // sameSite: "lax" allows the cookie to be sent on redirects
    // maxAge: 10 minutes is enough time to complete the OAuth flow
    const cookieStore = await cookies();
    cookieStore.set("oauth_state", state, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 60 * 10, // 10 minutes
      path: "/",
    });

    // -------------------------------------------------------------------------
    // STEP 3: Generate the Google OAuth URL
    // -------------------------------------------------------------------------
    // This URL includes:
    // - client_id: Identifies our app to Google
    // - redirect_uri: Where to send the user after login
    // - scope: What data we're requesting (email, name)
    // - state: Our CSRF protection token
    const url = generateGoogleAuthUrl(state);

    // -------------------------------------------------------------------------
    // STEP 4: Return the URL
    // -------------------------------------------------------------------------
    // Frontend will redirect the user to this URL
    return NextResponse.json({ url });
  } catch (error) {
    console.error("Error initiating Google OAuth:", error);

    return NextResponse.json(
      { error: "Failed to initiate Google login" },
      { status: 500 }
    );
  }
}
