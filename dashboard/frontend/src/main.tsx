import React from "react";
import ReactDOM from "react-dom/client";
import { AuthenticatedApp } from "./LoginScreen";
import { NotificationCenter } from "./ui";
import "./tokens.css";
import "./styles.css";
import "./product.css";
import "./shell.css";
import "./workspace.css";
import "./blue/blue.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <NotificationCenter />
    <AuthenticatedApp />
  </React.StrictMode>,
);
