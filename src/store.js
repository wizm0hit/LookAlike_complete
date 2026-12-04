import { getSettings } from "./config.js";

const defaults = getSettings();

// In-memory persistence store for LookAlike SOC Engine (investigations, policies, feedback, settings, screenshots)
export const store = {
  investigations: new Map(), // id -> { summary, report }
  feedbackLogs: [],
  domainPolicies: new Map(), // domain -> policyRecord
  screenshots: new Map(), // screenshotId -> Buffer
  settings: {
    sensitivity_offset: 0,
    slm_enabled: defaults.slmEnabled,
    ollama_base_url: defaults.ollamaBaseUrl,
    ollama_model: defaults.ollamaModel,
    slm_timeout_seconds: Math.round(defaults.slmTimeoutMs / 1000),
  },
};
