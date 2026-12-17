import React from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

/**
 * Shared authenticated application shell for protected LANShield routes.
 *
 * Provides one persistent semantic header, primary navigation (`Dashboard` and
 * `Account`), active user display, `Logout` action backed by `AuthContext`,
 * keyboard skip link, and a single `<main>` landmark wrapping `<Outlet />`.
 */
export const AppShell: React.FC = () => {
  const { user, logout } = useAuth();

  return (
    <>
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <header className="app-header">
        <div className="app-header__inner">
          <div className="app-brand-group">
            <Link to="/" className="app-brand">
              LANShield
            </Link>
            <span className="badge">Control Plane</span>
          </div>

          <nav aria-label="Primary" className="app-nav">
            <NavLink
              to="/"
              end
              className={({ isActive }) =>
                isActive ? "nav-link nav-link--active" : "nav-link"
              }
            >
              Dashboard
            </NavLink>
            <NavLink
              to="/account"
              className={({ isActive }) =>
                isActive ? "nav-link nav-link--active" : "nav-link"
              }
            >
              Account
            </NavLink>
          </nav>

          <div className="user-bar">
            <span className="muted">
              Signed in as <strong>{user?.username}</strong>
              {user?.role ? ` (${user.role})` : ""}
            </span>
            <button type="button" className="btn btn-secondary" onClick={logout}>
              Logout
            </button>
          </div>
        </div>
      </header>

      <main id="main-content" className="page-container" tabIndex={-1}>
        <Outlet />
      </main>
    </>
  );
};
