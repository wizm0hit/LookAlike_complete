import path from "path";
import express from "express";
import { getSettings } from "./src/config.js";
import apiRouter from "./src/routes/api.js";

const settings = getSettings();
const app = express();

app.use(express.json({ limit: "12mb" }));
app.use(express.urlencoded({ extended: true, limit: "12mb" }));

// CORS for API consumption
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// API Routes
app.use(apiRouter);

// Serve LookAlike SOC Dashboard static assets
app.use("/css", express.static(path.join(settings.frontendDir, "css")));
app.use("/js", express.static(path.join(settings.frontendDir, "js")));
app.use("/assets", express.static(path.join(settings.frontendDir, "assets")));

app.get("/", (_req, res) => {
  res.sendFile(path.join(settings.frontendDir, "index.html"));
});

app.listen(settings.port, settings.host, () => {
  console.log(`${settings.appName} listening on http://${settings.host}:${settings.port}`);
});
