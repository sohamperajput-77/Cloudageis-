import { createRoot } from "react-dom/client";
import CloudAegis from "./CloudAegis";
import { Toaster } from "sonner";
import "./styles.css";
createRoot(document.getElementById("root")!).render(
  <>
    <CloudAegis />
    <Toaster richColors />
  </>,
);
