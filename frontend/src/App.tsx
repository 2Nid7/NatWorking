import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { LandingPage } from "./pages/LandingPage";

/**
 * Root React component defining client-side routes using React Router.
 */
export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <Routes>
        {/* Primary landing route */}
        <Route path="/" element={<LandingPage />} />
        {/* Redirect unknown routes back to landing page during Phase 1 */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
};

export default App;
