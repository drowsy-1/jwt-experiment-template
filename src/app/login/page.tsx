// =============================================================================
// LOGIN PAGE
// =============================================================================
//
// This page provides two ways to log in:
// 1. Google OIDC - Click button, redirect to Google, come back authenticated
// 2. Email/Name form - Simple form submission for users without Google
//
// Both methods result in a JWT being set as an HTTP-only cookie.
//
// =============================================================================

"use client"; // This is a Client Component (runs in browser)

import { useState, FormEvent } from "react";
import { useRouter } from "next/navigation";

// =============================================================================
// COMPONENT
// =============================================================================

export default function LoginPage() {
  // -------------------------------------------------------------------------
  // STATE
  // -------------------------------------------------------------------------
  // We track form inputs and loading/error states

  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");

  // Next.js router for navigation after login
  const router = useRouter();

  // -------------------------------------------------------------------------
  // GOOGLE LOGIN HANDLER
  // -------------------------------------------------------------------------
  // When user clicks "Login with Google":
  // 1. Call our API to get the Google OAuth URL
  // 2. Redirect the user to Google
  // 3. Google will redirect back to our callback URL after login

  const handleGoogleLogin = async () => {
    setIsLoading(true);
    setError("");

    try {
      // Call our API endpoint that generates the Google OAuth URL
      // This endpoint also sets a state cookie for CSRF protection
      const response = await fetch("/api/auth/google");

      if (!response.ok) {
        throw new Error("Failed to initiate Google login");
      }

      const data = await response.json();

      // Redirect to Google's login page
      // After login, Google redirects to /api/auth/google/callback
      window.location.href = data.url;
    } catch (err) {
      setError("Failed to start Google login. Please try again.");
      setIsLoading(false);
    }
  };

  // -------------------------------------------------------------------------
  // EMAIL/NAME FORM HANDLER
  // -------------------------------------------------------------------------
  // When user submits the email/name form:
  // 1. Validate inputs
  // 2. Send to our API
  // 3. API creates JWT and sets cookie
  // 4. Redirect to home page

  const handleEmailLogin = async (e: FormEvent) => {
    // Prevent default form submission (which would reload the page)
    e.preventDefault();

    setIsLoading(true);
    setError("");

    // Basic validation
    if (!email || !name) {
      setError("Please enter both email and name");
      setIsLoading(false);
      return;
    }

    // Simple email format validation using regex
    // This checks for: something@something.something
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      setError("Please enter a valid email address");
      setIsLoading(false);
      return;
    }

    try {
      // Send login request to our API
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email, name }),
      });

      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.error || "Login failed");
      }

      // Login successful! Redirect to home page
      // The JWT cookie is already set by the API
      router.push("/");
      router.refresh(); // Refresh to update server components
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
      setIsLoading(false);
    }
  };

  // -------------------------------------------------------------------------
  // RENDER
  // -------------------------------------------------------------------------

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 p-4">
      <div className="w-full max-w-md">
        {/* Header */}
        <div className="text-center mb-8">
          <h1 className="text-3xl font-bold text-gray-900">Danny Infinity</h1>
          <p className="text-gray-600 mt-2">
            Sign in to access the site
          </p>
        </div>

        {/* Login Card */}
        <div className="bg-white rounded-lg shadow-md p-6">
          {/* Error Message */}
          {error && (
            <div className="mb-4 p-3 bg-red-100 border border-red-400 text-red-700 rounded">
              {error}
            </div>
          )}

          {/* Google Login Button */}
          {/*
            WHY A SEPARATE BUTTON FOR GOOGLE?
            Google OAuth requires a redirect - we can't do it in a form.
            The flow is: Click -> API call -> Redirect to Google -> Callback
          */}
          <button
            onClick={handleGoogleLogin}
            disabled={isLoading}
            className="w-full flex items-center justify-center gap-3 px-4 py-3
                     border border-gray-300 rounded-lg shadow-sm
                     bg-white hover:bg-gray-50
                     disabled:opacity-50 disabled:cursor-not-allowed
                     transition-colors"
          >
            {/* Google Icon (simple SVG) */}
            <svg className="w-5 h-5" viewBox="0 0 24 24">
              <path
                fill="#4285F4"
                d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
              />
              <path
                fill="#34A853"
                d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
              />
              <path
                fill="#FBBC05"
                d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"
              />
              <path
                fill="#EA4335"
                d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"
              />
            </svg>
            <span className="text-gray-700 font-medium">
              Continue with Google
            </span>
          </button>

          {/* Divider */}
          <div className="my-6 flex items-center">
            <div className="flex-1 border-t border-gray-300" />
            <span className="px-4 text-sm text-gray-500">or</span>
            <div className="flex-1 border-t border-gray-300" />
          </div>

          {/* Email/Name Form */}
          {/*
            WHY ALLOW EMAIL/NAME LOGIN?
            1. Not everyone has a Google account
            2. Some users prefer not to use social login
            3. Simpler for testing/development

            NOTE: This is NOT verifying the email is real.
            For a production app, you'd want email verification.
          */}
          <form onSubmit={handleEmailLogin}>
            {/* Name Input */}
            <div className="mb-4">
              <label
                htmlFor="name"
                className="block text-sm font-medium text-gray-700 mb-1"
              >
                Name
              </label>
              <input
                type="text"
                id="name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Your name"
                disabled={isLoading}
                className="w-full px-3 py-2 border border-gray-300 rounded-lg
                         focus:ring-2 focus:ring-blue-500 focus:border-blue-500
                         disabled:bg-gray-100 disabled:cursor-not-allowed"
              />
            </div>

            {/* Email Input */}
            <div className="mb-6">
              <label
                htmlFor="email"
                className="block text-sm font-medium text-gray-700 mb-1"
              >
                Email
              </label>
              <input
                type="email"
                id="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                disabled={isLoading}
                className="w-full px-3 py-2 border border-gray-300 rounded-lg
                         focus:ring-2 focus:ring-blue-500 focus:border-blue-500
                         disabled:bg-gray-100 disabled:cursor-not-allowed"
              />
            </div>

            {/* Submit Button */}
            <button
              type="submit"
              disabled={isLoading}
              className="w-full px-4 py-3 bg-blue-600 text-white rounded-lg
                       hover:bg-blue-700 focus:ring-2 focus:ring-blue-500
                       disabled:opacity-50 disabled:cursor-not-allowed
                       transition-colors font-medium"
            >
              {isLoading ? "Signing in..." : "Sign in with Email"}
            </button>
          </form>
        </div>

        {/* Footer */}
        <p className="text-center text-sm text-gray-500 mt-6">
          We only collect your email and name to personalize your experience.
        </p>
      </div>
    </div>
  );
}
