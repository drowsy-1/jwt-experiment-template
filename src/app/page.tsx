// =============================================================================
// PROTECTED HOME PAGE
// =============================================================================
//
// This is the main page of Danny Infinity.
// It's a SERVER COMPONENT that checks authentication.
//
// SERVER COMPONENTS vs CLIENT COMPONENTS:
// - Server Component (default): Runs on the server, can access cookies directly
// - Client Component ("use client"): Runs in browser, needs API calls for auth
//
// WHY USE SERVER COMPONENT FOR AUTH CHECK?
// 1. Faster: No client-side JavaScript needed for initial auth check
// 2. Secure: Sensitive logic runs on server, not exposed to browser
// 3. SEO-friendly: Page content is rendered on server
// 4. No loading flash: User sees final state immediately
//
// THE FLOW:
// 1. Server receives request with cookie
// 2. We read and verify the JWT from the cookie
// 3. If valid: Show the protected content
// 4. If invalid: Redirect to login page
//
// NOTE: We also use middleware (middleware.ts) to redirect unauthenticated
// users before this page even loads. This is belt-and-suspenders security.
//
// =============================================================================

import { redirect } from "next/navigation";
import { getCurrentUser } from "@/lib/auth";
import LogoutButton from "@/components/LogoutButton";

// =============================================================================
// PAGE COMPONENT
// =============================================================================

export default async function HomePage() {
  // ---------------------------------------------------------------------------
  // CHECK AUTHENTICATION
  // ---------------------------------------------------------------------------
  // Get the current user from the JWT cookie.
  // If no valid token exists, user is null.
  const user = await getCurrentUser();

  // If not authenticated, redirect to login
  // redirect() throws an error that Next.js catches to perform the redirect
  // This is the "belt" in our belt-and-suspenders approach (middleware is the "suspenders")
  if (!user) {
    redirect("/login");
  }

  // ---------------------------------------------------------------------------
  // RENDER PROTECTED CONTENT
  // ---------------------------------------------------------------------------
  // If we reach here, the user is authenticated!

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Header with user info and logout */}
      <header className="bg-white shadow-sm">
        <div className="max-w-4xl mx-auto px-4 py-4 flex justify-between items-center">
          <h1 className="text-xl font-bold text-gray-900">Danny Infinity</h1>

          {/* User info and logout button */}
          <div className="flex items-center gap-4">
            <span className="text-gray-600 text-sm">
              {user.name}
            </span>
            <LogoutButton />
          </div>
        </div>
      </header>

      {/* Main content */}
      <main className="max-w-4xl mx-auto px-4 py-8">
        {/* Welcome message */}
        <div className="bg-white rounded-lg shadow-md p-6 mb-6">
          <h2 className="text-2xl font-bold text-gray-900 mb-2">
            Welcome, {user.name}!
          </h2>
          <p className="text-gray-600">
            You are logged in as <strong>{user.email}</strong>
          </p>
        </div>

        {/* Example protected content */}
        <div className="bg-white rounded-lg shadow-md p-6">
          <h3 className="text-lg font-semibold text-gray-900 mb-4">
            Protected Content
          </h3>
          <p className="text-gray-600 mb-4">
            This content is only visible to authenticated users.
            Your session is maintained via a secure HTTP-only cookie
            containing a signed JWT.
          </p>

          {/* How it works section */}
          <div className="bg-gray-50 rounded p-4 mt-4">
            <h4 className="font-medium text-gray-900 mb-2">
              How Your Authentication Works:
            </h4>
            <ol className="list-decimal list-inside text-gray-600 space-y-1 text-sm">
              <li>You logged in via Google OAuth or the email/name form</li>
              <li>The server created a JWT containing your email and name</li>
              <li>The JWT was signed with a secret key (can&apos;t be forged)</li>
              <li>The JWT is stored in an HTTP-only cookie (JavaScript can&apos;t read it)</li>
              <li>Every request includes the cookie automatically</li>
              <li>The server verifies the JWT signature on each request</li>
              <li>Your session lasts 7 days, then you&apos;ll need to log in again</li>
            </ol>
          </div>
        </div>
      </main>
    </div>
  );
}
