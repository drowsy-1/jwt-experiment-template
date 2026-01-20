// =============================================================================
// EMAIL/NAME LOGIN ENDPOINT
// =============================================================================
//
// This endpoint handles the simple email/name form login.
//
// IMPORTANT SECURITY NOTE:
// This endpoint does NOT verify that the email belongs to the user!
// In a production app, you would typically:
// 1. Send a verification email with a magic link, or
// 2. Require a password (which means you need secure password storage), or
// 3. Use email-based OTP (one-time password)
//
// For this simple implementation, we're trusting the user's input.
// This is suitable for:
// - Internal tools where all users are trusted
// - Demo/prototype applications
// - Sites where email verification isn't critical
//
// THE FLOW:
// 1. Receive email and name from the form
// 2. Validate the inputs
// 3. Create a JWT containing the user info
// 4. Set the JWT as an HTTP-only cookie
// 5. Return success
//
// =============================================================================

import { NextRequest, NextResponse } from "next/server";
import { createToken, setAuthCookie } from "@/lib/auth";

// =============================================================================
// POST /api/auth/login
// =============================================================================

export async function POST(request: NextRequest) {
  try {
    // -------------------------------------------------------------------------
    // STEP 1: Parse request body
    // -------------------------------------------------------------------------
    // Extract email and name from the JSON body
    const body = await request.json();
    const { email, name } = body;

    // -------------------------------------------------------------------------
    // STEP 2: Validate inputs
    // -------------------------------------------------------------------------
    // Server-side validation is CRITICAL even if you validate on the client.
    // Client-side validation can be bypassed; server-side cannot.

    // Check both fields are present
    if (!email || !name) {
      return NextResponse.json(
        { error: "Email and name are required" },
        { status: 400 } // 400 Bad Request
      );
    }

    // Validate email format
    // This regex checks for: something@something.something
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return NextResponse.json(
        { error: "Invalid email format" },
        { status: 400 }
      );
    }

    // Validate name isn't just whitespace and has reasonable length
    const trimmedName = name.trim();
    if (trimmedName.length < 1 || trimmedName.length > 100) {
      return NextResponse.json(
        { error: "Name must be between 1 and 100 characters" },
        { status: 400 }
      );
    }

    // Sanitize inputs
    // Remove any HTML tags to prevent XSS if we ever display these
    const sanitizedEmail = email.toLowerCase().trim();
    const sanitizedName = trimmedName.replace(/<[^>]*>/g, "");

    // -------------------------------------------------------------------------
    // STEP 3: Create JWT
    // -------------------------------------------------------------------------
    // Create a signed JWT containing the user's email and name.
    // This token will be used to identify the user on subsequent requests.
    const token = await createToken({
      email: sanitizedEmail,
      name: sanitizedName,
    });

    // -------------------------------------------------------------------------
    // STEP 4: Set authentication cookie
    // -------------------------------------------------------------------------
    // Store the JWT in an HTTP-only cookie.
    // HTTP-only means JavaScript cannot read it (prevents XSS token theft)
    await setAuthCookie(token);

    // -------------------------------------------------------------------------
    // STEP 5: Return success
    // -------------------------------------------------------------------------
    // No need to return the token - it's already in the cookie.
    // We return user info so the frontend can update the UI immediately.
    return NextResponse.json({
      success: true,
      user: {
        email: sanitizedEmail,
        name: sanitizedName,
      },
    });
  } catch (error) {
    // Log the error for debugging
    console.error("Login error:", error);

    // Return a generic error message
    // Don't expose internal error details to the client
    return NextResponse.json(
      { error: "Login failed. Please try again." },
      { status: 500 } // 500 Internal Server Error
    );
  }
}
