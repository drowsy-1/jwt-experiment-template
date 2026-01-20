// =============================================================================
// LOGOUT ENDPOINT
// =============================================================================
//
// This endpoint logs the user out by clearing their authentication cookie.
//
// HOW LOGOUT WORKS:
// Since we're using JWTs in cookies (stateless authentication), logging out
// is simple - just delete the cookie! There's no server-side session to clear.
//
// SECURITY CONSIDERATIONS:
// - JWTs are stateless, so we can't truly "invalidate" a token
// - The token remains valid until it expires
// - For high-security apps, you might want:
//   - Short token expiration times
//   - A token blacklist (but this adds state)
//   - Token rotation on sensitive actions
//
// For most applications, clearing the cookie is sufficient because:
// - The token is in an HTTP-only cookie, so JS can't access it
// - Once the cookie is deleted, the browser won't send the token
// - Even if someone stole the token, it will expire eventually
//
// =============================================================================

import { NextResponse } from "next/server";
import { clearAuthCookie } from "@/lib/auth";

// =============================================================================
// POST /api/auth/logout
// =============================================================================
// We use POST instead of GET for logout because:
// 1. It's a state-changing operation (best practice)
// 2. Prevents logout via CSRF (clicking a malicious link)
// 3. Some browsers pre-fetch GET requests, which could log users out

export async function POST() {
  try {
    // -------------------------------------------------------------------------
    // Clear the authentication cookie
    // -------------------------------------------------------------------------
    // This sets the cookie's maxAge to 0, telling the browser to delete it
    await clearAuthCookie();

    // -------------------------------------------------------------------------
    // Return success
    // -------------------------------------------------------------------------
    return NextResponse.json({ success: true });
  } catch (error) {
    console.error("Logout error:", error);

    // Even if something goes wrong, try to indicate success
    // The important thing is the user thinks they're logged out
    return NextResponse.json({ success: true });
  }
}
