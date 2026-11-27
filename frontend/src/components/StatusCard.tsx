import React from "react";

interface StatusCardProps {
  title: string;
  value: string;
  tone?: "ok" | "warn" | "neutral";
  subtitle?: string;
}

/**
 * Reusable status indicator card used on the landing dashboard.
 */
export const StatusCard: React.FC<StatusCardProps> = ({
  title,
  value,
  tone = "neutral",
  subtitle,
}) => {
  return (
    <div className={`status-card status-card--${tone}`}>
      <span className="status-card__title">{title}</span>
      <strong className="status-card__value">{value}</strong>
      {subtitle && <span className="status-card__subtitle">{subtitle}</span>}
    </div>
  );
};
