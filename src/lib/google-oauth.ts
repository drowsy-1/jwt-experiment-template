// =============================================================================
// GOOGLE OIDC (OpenID Connect) IMPLEMENTATION
// =============================================================================
//
// WHAT IS OIDC?
// OIDC (OpenID Connect) is a layer on top of OAuth 2.0 that adds identity.
// - OAuth 2.0: "This app can access your Google Drive" (authorization)
// - OIDC: "This person is john@gmail.com" (authentication/identity)
//
// THE OIDC FLOW (Authorization Code Flow):
//
// ┌──────────┐     ┌──────────┐     ┌──────────┐
// │  User's  │     │   Your   │     │  Google  │
// │ Browser  │     │  Server  │     │  Server  │
// └────┬─────┘     └────┬─────┘     └────┬─────┘
//      │                │                │
//      │ 1. Click       │                │
//      │ "Login with    │                │
//      │  Google"       │                │
//      │───────────────>│                │
//      │                │                │
//      │ 2. Redirect to │                │
//      │ Google with    │                │
//      │ client_id,     │                │
//      │ redirect_uri,  │                │
//      │ scope, state   │                │
//      │<───────────────│                │
//      │                │                │
//      │ 3. User logs into Google        │
//      │ and grants permission           │
//      │────────────────────────────────>│
//      │                │                │
//      │ 4. Google redirects back        │
//      │ with authorization CODE         │
//      │<────────────────────────────────│
//      │                │                │
//      │ 5. Browser follows              │
//      │ redirect to your server         │
//      │───────────────>│                │
//      │                │                │
//      │                │ 6. Exchange    │
//      │                │ CODE for       │
//      │                │ tokens         │
//      │                │───────────────>│
//      │                │                │
//      │                │ 7. Receive     │
//      │                │ access_token   │
//      │                │ & id_token     │
//      │                │<───────────────│
//      │                │                │
//      │                │ 8. Extract user│
//      │                │ info from      │
//      │                │ id_token       │
//      │                │                │
//      │ 9. Set session │                │
//      │ cookie & redirect               │
//      │<───────────────│                │
//
// WHY SO COMPLICATED?
// Security! The authorization code can only be used once, and exchanging it
// requires your client_secret (which only your server knows). This prevents
// attackers from stealing tokens even if they intercept the redirect.
//
// =============================================================================

// =============================================================================
// CONFIGURATION
// =============================================================================

// Google's OAuth 2.0 endpoints
// These are standardized URLs that Google provides for authentication
const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";

/**
 * Get the redirect URI for Google OAuth callback
 *
 * This is where Google sends the user after they log in.
 * MUST match exactly what you configured in Google Cloud Console!
 */
function getRedirectUri(): string {
  const baseUrl = process.env.NEXT_PUBLIC_APP_URL || "http://localhost:3000";
  return `${baseUrl}/api/auth/google/callback`;
}

// =============================================================================
// STEP 1: GENERATE AUTHORIZATION URL
// =============================================================================

/**
 * Generate the URL to redirect users to Google's login page
 *
 * PARAMETERS EXPLAINED:
 *
 * - client_id: Identifies YOUR application to Google
 *   (Public - safe to expose in browser)
 *
 * - redirect_uri: Where Google sends user after login
 *   (Must be registered in Google Cloud Console)
 *
 * - response_type: We want an authorization "code"
 *   (Code is exchanged server-side for tokens)
 *
 * - scope: What information/access we're requesting
 *   - "openid": We want OIDC (identity information)
 *   - "email": We want the user's email address
 *   - "profile": We want the user's name/picture
 *
 * - state: Random string to prevent CSRF attacks
 *   (We verify this matches when Google redirects back)
 *
 * - access_type: "offline" gives us a refresh token
 *   (Not needed for simple login, but good practice)
 *
 * - prompt: "consent" forces the consent screen
 *   (Use "select_account" to let user choose account)
 *
 * @param state - Random string for CSRF protection
 * @returns The full URL to redirect the user to
 */
export function generateGoogleAuthUrl(state: string): string {
  // Check that we have the required environment variables
  const clientId = process.env.GOOGLE_CLIENT_ID;
  if (!clientId) {
    throw new Error("GOOGLE_CLIENT_ID environment variable is not set");
  }

  // URLSearchParams safely encodes special characters
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: getRedirectUri(),
    response_type: "code",
    scope: "openid email profile",
    state: state,
    access_type: "offline",
    prompt: "select_account", // Let user choose which Google account
  });

  return `${GOOGLE_AUTH_URL}?${params.toString()}`;
}

// =============================================================================
// STEP 2: EXCHANGE CODE FOR TOKENS
// =============================================================================

/**
 * Exchange the authorization code for tokens
 *
 * WHY DO THIS SERVER-SIDE?
 * The client_secret must stay secret! If it's exposed,
 * attackers could impersonate your application.
 *
 * WHAT WE GET BACK:
 * - access_token: Used to call Google APIs (we don't need this)
 * - id_token: Contains user info (email, name, picture) - THIS IS WHAT WE WANT
 * - refresh_token: Used to get new tokens (we don't need this for simple login)
 *
 * @param code - The authorization code from Google's redirect
 * @returns Object containing access_token, id_token, and possibly refresh_token
 */
export async function exchangeCodeForTokens(code: string): Promise<{
  access_token: string;
  id_token: string;
  refresh_token?: string;
}> {
  // Check required environment variables
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;

  if (!clientId || !clientSecret) {
    throw new Error("Google OAuth credentials are not configured");
  }

  // Make a POST request to Google's token endpoint
  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: {
      // Form-encoded data (not JSON) is required by OAuth spec
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      code: code, // The authorization code we received
      client_id: clientId, // Our app's ID
      client_secret: clientSecret, // Our app's secret (NEVER expose this!)
      redirect_uri: getRedirectUri(), // Must match the original request
      grant_type: "authorization_code", // We're exchanging a code for tokens
    }),
  });

  // Handle errors
  if (!response.ok) {
    const error = await response.text();
    console.error("Token exchange failed:", error);
    throw new Error("Failed to exchange authorization code for tokens");
  }

  return response.json();
}

// =============================================================================
// STEP 3: DECODE THE ID TOKEN
// =============================================================================

/**
 * Decode and extract user info from the ID token
 *
 * WHAT IS AN ID TOKEN?
 * An ID token is a JWT (like the ones we create) but signed by Google.
 * It contains claims about the user's identity.
 *
 * STRUCTURE:
 * - header: Algorithm and key ID used for signing
 * - payload: User information (what we want)
 * - signature: Proof that Google created this token
 *
 * SHOULD WE VERIFY THE SIGNATURE?
 * In production, YES! You should verify using Google's public keys.
 * For simplicity, we're just decoding since:
 * 1. We got this token directly from Google over HTTPS
 * 2. We exchanged a code that required our client_secret
 *
 * For a more secure implementation, use:
 * https://www.googleapis.com/oauth2/v3/certs to verify
 *
 * @param idToken - The ID token JWT from Google
 * @returns Object containing user info (email, name, picture, etc.)
 */
export function decodeIdToken(idToken: string): {
  email: string;
  name: string;
  picture?: string;
  email_verified: boolean;
  sub: string; // Google's unique user ID
} {
  // JWT format: header.payload.signature
  // We want the middle part (payload)
  const parts = idToken.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid ID token format");
  }

  // The payload is base64url encoded - decode it
  // Note: base64url uses - and _ instead of + and /
  const payload = parts[1];

  // Convert base64url to base64, then decode
  const base64 = payload.replace(/-/g, "+").replace(/_/g, "/");

  // atob decodes base64 in Node.js/browser
  // Buffer is more reliable in Node.js
  const decoded = Buffer.from(base64, "base64").toString("utf-8");

  // Parse the JSON payload
  const userInfo = JSON.parse(decoded);

  return {
    email: userInfo.email,
    name: userInfo.name,
    picture: userInfo.picture,
    email_verified: userInfo.email_verified,
    sub: userInfo.sub,
  };
}

// =============================================================================
// HELPER: GENERATE RANDOM STATE
// =============================================================================

/**
 * Generate a random state string for CSRF protection
 *
 * WHY DO WE NEED STATE?
 * Without state, an attacker could:
 * 1. Start an OAuth flow themselves
 * 2. Get the redirect URL with their authorization code
 * 3. Trick you into clicking that URL
 * 4. You'd be logged in as THEM (CSRF attack)
 *
 * With state:
 * 1. We generate random state and store it in a cookie
 * 2. State is included in the OAuth URL
 * 3. Google includes the state in the callback
 * 4. We verify the state matches our cookie
 * 5. Attacker can't forge this because they don't have your cookie
 *
 * @returns A random 32-character hex string
 */
export function generateState(): string {
  // Generate 16 random bytes = 32 hex characters
  // This is cryptographically secure random
  const array = new Uint8Array(16);
  crypto.getRandomValues(array);

  // Convert bytes to hex string
  return Array.from(array)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
