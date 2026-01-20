// =============================================================================
// LOGOUT BUTTON COMPONENT
// =============================================================================
//
// A client component that handles logging out.
//
// WHY IS THIS A CLIENT COMPONENT?
// The logout action requires:
// 1. An onClick handler (client-side JavaScript)
// 2. Making an API call (fetch)
// 3. Redirecting after logout
//
// Server components can't have onClick handlers because they run on the server
// and send HTML to the browser - no JavaScript.
//
// CLIENT COMPONENT PATTERN:
// We keep this component small and focused on the interactive part.
// The parent page (page.tsx) is a server component that does the auth check.
// This pattern gives us:
// - Fast initial load (server-rendered page)
// - Interactivity where needed (logout button)
//
// =============================================================================

"use client"; // This directive makes this a Client Component

import { useState } from "react";
import { useRouter } from "next/navigation";

export default function LogoutButton() {
  // -------------------------------------------------------------------------
  // STATE
  // -------------------------------------------------------------------------
  const [isLoading, setIsLoading] = useState(false);

  // Next.js router for navigation
  const router = useRouter();

  // -------------------------------------------------------------------------
  // LOGOUT HANDLER
  // -------------------------------------------------------------------------
  const handleLogout = async () => {
    setIsLoading(true);

    try {
      // Call the logout API endpoint
      // This clears the authentication cookie on the server
      const response = await fetch("/api/auth/logout", {
        method: "POST", // POST because it's a state-changing operation
      });

      if (!response.ok) {
        throw new Error("Logout failed");
      }

      // Redirect to login page
      // router.push() navigates client-side
      // router.refresh() tells Next.js to revalidate server components
      router.push("/login");
      router.refresh();
    } catch (error) {
      console.error("Logout error:", error);
      // Even if logout fails server-side, redirect to login
      // The user wants to log out, so we should respect that intent
      router.push("/login");
      router.refresh();
    }
  };

  // -------------------------------------------------------------------------
  // RENDER
  // -------------------------------------------------------------------------
  return (
    <button
      onClick={handleLogout}
      disabled={isLoading}
      className="px-4 py-2 text-sm font-medium text-gray-700
               bg-gray-100 rounded-lg hover:bg-gray-200
               disabled:opacity-50 disabled:cursor-not-allowed
               transition-colors"
    >
      {isLoading ? "Logging out..." : "Log out"}
    </button>
  );
}
