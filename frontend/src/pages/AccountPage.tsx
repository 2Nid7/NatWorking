import React from "react";
import { ChangePasswordForm } from "../components/ChangePasswordForm";

/**
 * Authenticated user account and password management page (`/account`).
 */
export const AccountPage: React.FC = () => {
  return (
    <>
      <section className="hero">
        <h1>Account Settings</h1>
        <p>
          Manage your LANShield credentials. Note: updating your password does
          not revoke previously issued tokens on other devices until they expire.
        </p>
      </section>

      <div className="section account-layout">
        <ChangePasswordForm />
      </div>
    </>
  );
};
