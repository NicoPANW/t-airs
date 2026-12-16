# t-airs/terraform/gcp/variables.tf
# Input variable definitions for provisioning GCP networking, compute instances, and Prisma AIRS configuration.
# ==========================================
# GLOBAL VARIABLES
# ==========================================
variable "prisma_airs_ips" {
  description = "List of official Prisma AIRS Egress IPs"
  type        = list(string)
  default = [
    "3.210.133.47/32",
    "34.235.13.250/32",
    "34.75.54.101/32",
    "35.185.127.202/32",
    "35.197.73.227/32",
    "104.198.97.107/32",
    "136.117.114.204/32"
  ]
}

variable "gateway_provider" {
  description = "AI Gateway Provider (portkey or litellm)"
  type        = string
  default     = "portkey"

  validation {
    condition     = contains(["portkey", "litellm"], var.gateway_provider)
    error_message = "gateway_provider must be exactly \"portkey\" or \"litellm\" (lowercase)."
  }
}

variable "airs_key" {
  description = "Prisma AIRS API Key (Passed via TF_VAR_airs_key)"
  type        = string
  sensitive   = true
}

variable "airs_profile" {
  description = "Prisma AIRS Security Profile"
  type        = string
  default     = "default"
}

variable "airs_region" {
  description = "Prisma AIRS AI Runtime API region of your API key: us, de, in, sg, nl, jp, gb, frmod, au (see terraform/airs_regions.json)"
  type        = string
  default     = "us"

  validation {
    condition     = contains(keys(jsondecode(file("${path.module}/../airs_regions.json"))), var.airs_region)
    error_message = "airs_region must be one of the keys in terraform/airs_regions.json (us, de, in, sg, nl, jp, gb, frmod, au)."
  }
}

# ==========================================
# GCP-SPECIFIC VARIABLES
# ==========================================
variable "gcp_project_id" {
  description = "The GCP Project ID (Passed via TF_VAR_gcp_project_id)"
  type        = string
}

variable "gcp_region" {
  description = "The GCP Region for Vertex AI"
  type        = string
  default     = "us-central1"
}

variable "gcp_zone" {
  description = "Optional zone override. If empty, uses <region>-a when it exists, otherwise the first zone in the region."
  type        = string
  default     = ""
}

variable "gcp_vpc_name" {
  description = "Name of the GCP VPC"
  type        = string
  default     = "t-airs-vpc-gcp"
}

variable "gcp_subnet_cidr" {
  description = "CIDR block for the GCP Subnet"
  type        = string
  default     = "10.10.0.0/24"
}

variable "static_ip" {
  description = "Optional pre-allocated static external IP for the App VM. If empty, an ephemeral IP is used."
  type        = string
  default     = ""
}

variable "mcp_static_ip" {
  description = "Optional pre-allocated static external IP for the remote MCP VM. If empty, an ephemeral IP is used."
  type        = string
  default     = ""
}

variable "mcp_allowed_cidrs" {
  description = "CIDR ranges allowed to reach the MCP HTTP port (8080). Protected by MCP_AUTH_TOKEN Bearer auth."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "portkey_api_key" {
  description = "Prisma AIRS AI Gateway (Portkey) API Key"
  type        = string
  default     = ""
  sensitive   = true
}

variable "portkey_slug" {
  description = "Prisma AIRS AI Gateway LLM Integration Slug (e.g. @slug-name)"
  type        = string
  default     = ""
}

variable "portkey_mcp_slug" {
  description = "Prisma AIRS AI Gateway MCP Server Slug registered in MCP Registry"
  type        = string
  default     = "t-airs-sqlite"
}

variable "mcp_gateway_url" {
  description = "Optional full MCP Gateway URL override (e.g. for self-hosted Prisma AIRS AI Gateway in VPC)"
  type        = string
  default     = ""
}

variable "mcp_port" {
  description = "Listening TCP port for the remote MCP Streamable HTTP server"
  type        = number
  default     = 8080
}

variable "mcp_auth_token" {
  description = "Bearer token protecting the remote MCP VM (Passed via TF_VAR_mcp_auth_token). Leave empty to auto-generate."
  type        = string
  default     = ""
  sensitive   = true
}