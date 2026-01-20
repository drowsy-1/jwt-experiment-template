// =============================================================================
// AUTHENTICATION MIDDLEWARE
// =============================================================================
//
// Middleware runs BEFORE the request reaches your route handlers.
// Think of it as a bouncer at the door of your application.
//
// WHAT IS MIDDLEWARE?
// In Next.js, middleware is a function that runs on the Edge runtime
// (a lightweight JavaScript environment) for every matching request.
// It can:
// - Redirect users
// - Rewrite URLs
// - Modify headers
// - Check authentication
//
// WHY USE MIDDLEWARE FOR AUTH?
// 1. Performance: Runs before your page/API code loads
// 2. Centralized: One place for auth checks, not scattered across pages
// 3. Secure: Unauthenticated users never reach protected code
// 4. Edge-optimized: Runs close to the user for fast response
//
// THE FLOW:
// 1. Request comes in
// 2. Middleware checks if the route is protected
// 3. If protected, check for valid auth cookie
// 4. If valid: Continue to the route
// 5. If invalid: Redirect to login
//
// IMPORTANT LIMITATIONS:
// Middleware runs on the Edge runtime, which has restrictions:
// - Can't use Node.js APIs directly
// - Limited to Web APIs
// - We use jose library which works on Edge
//
// =============================================================================

import { NextRequest, NextResponse } from "next/server";
import { jwtVerify } from "jose";

// =============================================================================
// CONFIGURATION
// =============================================================================

// Name of the cookie containing our JWT
const COOKIE_NAME = "danny_infinity_auth";

// Routes that DON'T require authentication
// Everything else requires the user to be logged in
const PUBLIC_ROUTES = [
  "/login", // Login page must be accessible
  "/api/auth/login", // Login API endpoint
  "/api/auth/google", // Google OAuth initiation
  "/api/auth/google/callback", // Google OAuth callback
];

// Static files and Next.js internals to skip
// We don't want to run auth checks on images, fonts, etc.
const SKIP_PATTERNS = [
  "/_next", // Next.js internal routes
  "/favicon.ico", // Browser favicon
  "/public", // Public assets
];

// =============================================================================
// HELPER: Check if route should skip middleware
// =============================================================================

function shouldSkip(pathname: string): boolean {
  // Skip static files and Next.js internals
  for (const pattern of SKIP_PATTERNS) {
    if (pathname.startsWith(pattern)) {
      return true;
    }
  }
  return false;
}

// =============================================================================
// HELPER: Check if route is public (doesn't need auth)
// =============================================================================

function isPublicRoute(pathname: string): boolean {
  // Check exact matches
  for (const route of PUBLIC_ROUTES) {
    if (pathname === route || pathname.startsWith(route + "/")) {
      return true;
    }
  }
  return false;
}

// =============================================================================
// HELPER: Verify JWT token
// =============================================================================

async function verifyToken(token: string): Promise<boolean> {
  try {
    // Get the secret key
    const secret = process.env.JWT_SECRET;
    if (!secret) {
      console.error("JWT_SECRET not configured");
      return false;
    }

    // Encode secret for jose library
    const secretKey = new TextEncoder().encode(secret);

    // Verify the token
    // This checks:
    // - Signature is valid
    // - Token hasn't expired
    // - Issuer matches
    await jwtVerify(token, secretKey, {
      issuer: "danny-infinity",
    });

    return true;
  } catch (error) {
    // Token is invalid (expired, wrong signature, etc.)
    return false;
  }
}

// =============================================================================
// MIDDLEWARE FUNCTION
// =============================================================================

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // -------------------------------------------------------------------------
  // Skip middleware for static files and internals
  // -------------------------------------------------------------------------
  if (shouldSkip(pathname)) {
    return NextResponse.next();
  }

  // -------------------------------------------------------------------------
  // Allow access to public routes without auth
  // -------------------------------------------------------------------------
  if (isPublicRoute(pathname)) {
    // If user is logged in and trying to access login page,
    // redirect them to the home page
    const token = request.cookies.get(COOKIE_NAME)?.value;

    if (token && pathname === "/login") {
      const isValid = await verifyToken(token);
      if (isValid) {
        // Already logged in, redirect to home
        return NextResponse.redirect(new URL("/", request.url));
      }
    }

    // Allow access to public route
    return NextResponse.next();
  }

  // -------------------------------------------------------------------------
  // Check authentication for protected routes
  // -------------------------------------------------------------------------
  const token = request.cookies.get(COOKIE_NAME)?.value;

  // No token = not logged in
  if (!token) {
    // Redirect to login page
    // We could also return 401, but redirecting is better UX
    return NextResponse.redirect(new URL("/login", request.url));
  }

  // Verify the token is valid
  const isValid = await verifyToken(token);

  if (!isValid) {
    // Token is invalid (expired, tampered, etc.)
    // Clear the bad cookie and redirect to login
    const response = NextResponse.redirect(new URL("/login", request.url));

    // Delete the invalid cookie
    response.cookies.delete(COOKIE_NAME);

    return response;
  }

  // -------------------------------------------------------------------------
  // Token is valid - allow the request to proceed
  // -------------------------------------------------------------------------
  return NextResponse.next();
}

// =============================================================================
// MIDDLEWARE CONFIG
// =============================================================================
// This tells Next.js which routes should run the middleware.
// We run it on all routes and filter inside the middleware.
// You could also use a matcher pattern, but this gives us more control.

export const config = {
  // Match all routes except static files
  matcher: [
    /*
     * Match all request paths except:
     * - _next/static (static files)
     * - _next/image (image optimization files)
     * - favicon.ico (favicon file)
     * - public folder
     */
    "/((?!_next/static|_next/image|favicon.ico).*)",
  ],
};
