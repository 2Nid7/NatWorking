import React, { useEffect, useRef, useState } from "react";
import { changePassword } from "../api/authApi";

function countNonWhitespace(value: string): number {
  let count = 0;
  for (const ch of value) {
    if (!/\s/.test(ch)) {
      count += 1;
    }
  }
  return count;
}

/**
 * Password-update form for authenticated LANShield users.
 *
 * Performs client-side validation matching backend rules, submits via
 * `PUT /api/v1/auth/password` (which preserves the active session and supports
 * transparent token refresh), and clears sensitive password inputs on success.
 */
export const ChangePasswordForm: React.FC = () => {
  const [currentPassword, setCurrentPassword] = useState<string>("");
  const [newPassword, setNewPassword] = useState<string>("");
  const [confirmPassword, setConfirmPassword] = useState<string>("");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const submittingRef = useRef<boolean>(false);
  const isMountedRef = useRef<boolean>(true);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (submittingRef.current) {
      return;
    }

    setError(null);
    setSuccessMessage(null);

    if (currentPassword.length === 0) {
      setError("Please enter your current password.");
      return;
    }

    const nonWhitespaceCount = countNonWhitespace(newPassword);
    if (nonWhitespaceCount === 0) {
      setError("New password must not be blank or whitespace-only.");
      return;
    }
    if (nonWhitespaceCount < 8) {
      setError("New password must contain at least 8 non-whitespace characters.");
      return;
    }
    if (newPassword.length > 256) {
      setError("New password must be 256 characters or fewer.");
      return;
    }
    if (newPassword === currentPassword) {
      setError("New password must be different from your current password.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("New password and confirmation do not match.");
      return;
    }

    submittingRef.current = true;
    setSubmitting(true);

    try {
      const response = await changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      if (!isMountedRef.current) {
        return;
      }

      // Clear sensitive inputs immediately after a successful update while
      // keeping the user authenticated in the active session.
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setSuccessMessage(response.message || "Password updated successfully.");
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setError(
        err instanceof Error ? err.message : "Failed to update password."
      );
    } finally {
      submittingRef.current = false;
      if (isMountedRef.current) {
        setSubmitting(false);
      }
    }
  }

  return (
    <section className="auth-card account-card" aria-labelledby="change-password-heading">
      <h2 id="change-password-heading">Change Password</h2>
      <p className="muted">
        Update your account password. Your current browser session remains signed
        in after updating.
      </p>

      {error && (
        <div className="alert-error" role="alert">
          {error}
        </div>
      )}
      {successMessage && (
        <div className="alert-info" role="status">
          {successMessage}
        </div>
      )}

      <form className="auth-form" onSubmit={handleSubmit} noValidate>
        <label className="form-field">
          <span>Current Password</span>
          <input
            type="password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            autoComplete="current-password"
            required
            maxLength={256}
            disabled={submitting}
          />
        </label>

        <div className="form-field">
          <label htmlFor="new-password">New Password</label>
          <input
            id="new-password"
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            autoComplete="new-password"
            required
            minLength={8}
            maxLength={256}
            aria-describedby="new-password-hint"
            disabled={submitting}
          />
          <span id="new-password-hint" className="form-hint">
            Use at least 8 non-whitespace characters (up to 256 characters).
          </span>
        </div>

        <label className="form-field">
          <span>Confirm New Password</span>
          <input
            type="password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            autoComplete="new-password"
            required
            maxLength={256}
            disabled={submitting}
          />
        </label>

        <button type="submit" className="btn btn-primary" disabled={submitting}>
          {submitting ? "Updating Password..." : "Update Password"}
        </button>
      </form>
    </section>
  );
};
