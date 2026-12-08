import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import "./index.css";
import { CaptureProvider } from "./state/CaptureContext";

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <BrowserRouter>
      <CaptureProvider>
        <App />
      </CaptureProvider>
    </BrowserRouter>
  </React.StrictMode>,
);
