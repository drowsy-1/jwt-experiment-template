// =============================================================================
// JWT AUTHENTICATION UTILITIES
// =============================================================================
// This file handles creating and verifying JSON Web Tokens (JWTs)
//
// WHAT IS A JWT?
// A JWT is like a signed ticket that proves who you are. It has 3 parts:
//
// 1. HEADER: Metadata about the token (algorithm used, token type)
//    Example: { "alg": "HS256", "typ": "JWT" }
//
// 2. PAYLOAD: The actual data (user info, expiration time, etc.)
//    Example: { "email": "user@example.com", "name": "John", "exp": 1234567890 }
//
// 3. SIGNATURE: A cryptographic hash that proves the token wasn't tampered with
//    Created by: HMAC-SHA256(base64(header) + "." + base64(payload), secret)
//
// The final JWT looks like: xxxxx.yyyyy.zzzzz (header.payload.signature)
//
// WHY USE JWTs?
// - Stateless: Server doesn't need to store session data
// - Secure: Can't be forged without the secret key
// - Self-contained: Contains all needed user info
// =============================================================================

import { SignJWT, jwtVerify, JWTPayload } from "jose";
import { cookies } from "next/headers";

// =============================================================================
// TYPE DEFINITIONS
// =============================================================================

// This defines the shape of our user data stored in the JWT
// We only store what we need: email and name
export interface UserPayload {
  email: string;
  name: string;
}

// The full JWT payload includes our user data plus standard JWT fields
interface TokenPayload extends JWTPayload {
  email: string;
  name: string;
}

// =============================================================================
// CONFIGURATION
// =============================================================================

// Cookie name where we store the JWT
// Using a descriptive name helps with debugging
const COOKIE_NAME = "danny_infinity_auth";

// Token expiration time (7 days in seconds)
// After this time, the user must log in again
// Shorter = more secure but inconvenient, Longer = convenient but riskier
const TOKEN_EXPIRATION = 60 * 60 * 24 * 7; // 7 days

// =============================================================================
// HELPER FUNCTIONS
// =============================================================================

/**
 * Get the JWT secret key as a Uint8Array
 *
 * WHY Uint8Array?
 * The 'jose' library requires the secret as bytes, not a string.
 * TextEncoder converts the string to UTF-8 bytes.
 *
 * WHY throw an error if missing?
 * Without a secret, we can't sign or verify tokens securely.
 * Failing loudly prevents accidental security holes.
 */
function getSecretKey(): Uint8Array {
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    throw new Error(
      "JWT_SECRET environment variable is not set. " +
        "Please create a .env.local file with a JWT_SECRET value."
    );
  }

  // Ensure the secret is long enough for security
  // HS256 needs at least 256 bits (32 bytes) of entropy
  if (secret.length < 32) {
    throw new Error(
      "JWT_SECRET must be at least 32 characters long for security."
    );
  }

  return new TextEncoder().encode(secret);
}

// =============================================================================
// TOKEN CREATION
// =============================================================================

/**
 * Create a signed JWT containing user information
 *
 * FLOW:
 * 1. Take user's email and name
 * 2. Create a JWT with this data + expiration time
 * 3. Sign it with our secret key
 * 4. Return the token string
 *
 * @param user - Object containing email and name
 * @returns Promise<string> - The signed JWT token
 */
export async function createToken(user: UserPayload): Promise<string> {
  const secretKey = getSecretKey();

  // SignJWT is a builder pattern - we chain methods to configure the token
  const token = await new SignJWT({
    // These are our custom claims (the data we want to store)
    email: user.email,
    name: user.name,
  })
    // Set protected header
    // "alg" specifies the signing algorithm: HS256 = HMAC with SHA-256
    // This is a symmetric algorithm - same key signs and verifies
    .setProtectedHeader({ alg: "HS256" })

    // "iat" = "issued at" - when the token was created
    // Used to check token age and prevent replay attacks
    .setIssuedAt()

    // "exp" = "expiration time" - when the token becomes invalid
    // After this time, jwtVerify() will reject the token
    .setExpirationTime(`${TOKEN_EXPIRATION}s`)

    // "iss" = "issuer" - who created this token
    // Helps verify the token came from your app, not somewhere else
    .setIssuer("danny-infinity")

    // Actually sign the token with our secret
    .sign(secretKey);

  return token;
}

// =============================================================================
// TOKEN VERIFICATION
// =============================================================================

/**
 * Verify a JWT and extract the user data
 *
 * FLOW:
 * 1. Take the token string
 * 2. Verify the signature using our secret key
 * 3. Check that it hasn't expired
 * 4. Check that we issued it (issuer claim)
 * 5. Return the user data, or null if anything fails
 *
 * WHY return null instead of throwing?
 * Invalid tokens are expected (expired, tampered, etc.)
 * Returning null lets callers handle this gracefully
 *
 * @param token - The JWT string to verify
 * @returns Promise<UserPayload | null> - User data or null if invalid
 */
export async function verifyToken(token: string): Promise<UserPayload | null> {
  try {
    const secretKey = getSecretKey();

    // jwtVerify checks:
    // 1. Signature is valid (token wasn't tampered with)
    // 2. Token hasn't expired
    // 3. Issuer matches (if specified)
    const { payload } = await jwtVerify(token, secretKey, {
      issuer: "danny-infinity", // Must match what we set in createToken
    });

    // Cast to our expected type
    const typedPayload = payload as TokenPayload;

    // Extract just the user data we need
    return {
      email: typedPayload.email,
      name: typedPayload.name,
    };
  } catch (error) {
    // Token is invalid (expired, wrong signature, tampered, etc.)
    // Log for debugging but don't expose details to client
    console.error("Token verification failed:", error);
    return null;
  }
}

// =============================================================================
// COOKIE MANAGEMENT
// =============================================================================

/**
 * Set the authentication cookie with the JWT
 *
 * WHY use cookies instead of localStorage?
 * 1. httpOnly: JavaScript can't access it (prevents XSS attacks)
 * 2. secure: Only sent over HTTPS (prevents man-in-the-middle)
 * 3. sameSite: Prevents CSRF attacks
 * 4. Automatic: Browser sends cookie with every request
 *
 * @param token - The JWT to store in the cookie
 */
export async function setAuthCookie(token: string): Promise<void> {
  const cookieStore = await cookies();

  cookieStore.set(COOKIE_NAME, token, {
    // httpOnly: Cookie cannot be accessed by JavaScript
    // This is CRITICAL for security - prevents XSS attacks from stealing tokens
    httpOnly: true,

    // secure: Cookie only sent over HTTPS
    // We disable this in development (localhost uses HTTP)
    secure: process.env.NODE_ENV === "production",

    // sameSite: Controls when cookie is sent with cross-site requests
    // "lax" = Cookie sent with top-level navigations and GET from external sites
    // This provides CSRF protection while allowing normal navigation
    sameSite: "lax",

    // maxAge: How long the cookie lasts (in seconds)
    // Should match token expiration for consistency
    maxAge: TOKEN_EXPIRATION,

    // path: Cookie is valid for all routes
    path: "/",
  });
}

/**
 * Get the current user from the authentication cookie
 *
 * FLOW:
 * 1. Get the cookie value
 * 2. If no cookie, user is not logged in
 * 3. Verify the token and return user data
 *
 * @returns Promise<UserPayload | null> - User data or null if not authenticated
 */
export async function getCurrentUser(): Promise<UserPayload | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(COOKIE_NAME)?.value;

  // No cookie = not logged in
  if (!token) {
    return null;
  }

  // Verify token and return user data (or null if invalid)
  return verifyToken(token);
}

/**
 * Clear the authentication cookie (logout)
 *
 * WHY set maxAge to 0?
 * This tells the browser to delete the cookie immediately.
 * We also clear the value for extra safety.
 */
export async function clearAuthCookie(): Promise<void> {
  const cookieStore = await cookies();

  cookieStore.set(COOKIE_NAME, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 0, // Delete immediately
    path: "/",
  });
}
