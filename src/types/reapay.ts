export type NavId =
  | "dashboard"
  | "ai-intelligence"
  | "model-analysis"
  | "binary-analysis"
  | "ai-reverse-engineering"
  | "api-discovery"
  | "protocol-analysis"
  | "cryptography"
  | "ml-analysis"
  | "app-analysis"
  | "sdk-generator"
  | "documentation"
  | "sandbox"
  | "plugins"
  | "project-manager"
  | "server-api"
  | "settings"
  | "help-support";

export interface NavItem {
  id: NavId;
  label: string;
  labelBn: string;
  iconName: string;
  group?: "core" | "tools" | "system";
}

export interface ModuleDefinition {
  id: NavId;
  title: string;
  description: string;
  iconName: string;
  accentColor: "purple" | "blue" | "emerald" | "amber" | "cyan" | "green" | "indigo" | "violet" | "yellow" | "pink";
  pythonPackage: string;
  cliCommand: string;
  pythonSnippet: string;
  sampleTargetName: string;
  samplePayload: string;
  capabilities: string[];
}

export interface AnalysisFinding {
  severity: "info" | "warning" | "critical";
  title: string;
  detail: string;
}

export interface ProjectItem {
  id: string;
  title: string;
  subtitle: string;
  timeAgo: string;
  status: "Completed" | "Running" | "Queued";
  moduleId: NavId;
  iconColor: "blue" | "cyan" | "emerald" | "indigo";
  summary: string;
  pythonSnippet: string;
  findings: AnalysisFinding[];
}

export interface AnalyticsPoint {
  label: string;
  analyses: number;
  successRate: number;
}

export interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  timestamp: string;
  error?: boolean;
}

export interface NotificationItem {
  id: string;
  title: string;
  detail: string;
  time: string;
  unread: boolean;
}
