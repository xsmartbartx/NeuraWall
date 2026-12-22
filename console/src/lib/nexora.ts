/**
 * The NEXORA products, in the order of the menu on onenexora.com (packages/registry in the NEXORA
 * repository). Update this list when a product is added or moves.
 */
export const NEXORA_PRODUCTS = [
  { name: "Vigilo", about: "Website security scans", href: "https://vigilo.onenexora.com/dashboard" },
  { name: "NeuraWall", about: "AI firewall", href: "https://neurawall.onenexora.com/app/" },
  { name: "Linegist", about: "Log analysis", href: "https://linegist.onenexora.com" },
  { name: "NEXORA CSPM", about: "Cloud configuration checks", href: "https://app.cspm.onenexora.com" },
  { name: "Secure AI Gateway", about: "Governed model calls", href: "https://gateway.onenexora.com/app" },
  { name: "AUREX", about: "Financial research terminal", href: "https://aurex.onenexora.com/app" },
  { name: "CodeReviewer", about: "Pull request reviews", href: "https://codereviewer.onenexora.com/dashboard" },
  { name: "Prism", about: "Spreadsheet reporting", href: "https://prism.onenexora.com/datasets" },
] as const;

export const NEXORA_LINKS = [
  { name: "NEXORA Console", href: "https://console.onenexora.com" },
  { name: "Account", href: "https://account.onenexora.com" },
  { name: "onenexora.com", href: "https://onenexora.com" },
] as const;
