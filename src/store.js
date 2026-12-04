// In-memory persistence store for LookAlike SOC Engine (investigations, policies, feedback, settings, screenshots)

export const store = {
  investigations: new Map(), // id -> { record, report }
  feedbackLogs: [],
  domainPolicies: new Map(), // domain -> policyRecord
  screenshots: new Map(), // screenshotId -> Buffer
  settings: {
    sensitivity_offset: 0,
  },
};
