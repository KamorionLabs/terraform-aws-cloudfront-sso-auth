# -----------------------------------------------------------------------------
# Required Variables
# -----------------------------------------------------------------------------

variable "name" {
  description = "Name used for resources (e.g., 'myapp-staging')"
  type        = string
}

variable "saml_audience" {
  description = "SAML audience identifier (EntityID). Must match the Identity Center application configuration."
  type        = string
}

variable "idp_metadata" {
  description = "Identity Provider SAML metadata XML content. Download from Identity Center application settings."
  type        = string
  sensitive   = true
}

# -----------------------------------------------------------------------------
# Optional Variables
# -----------------------------------------------------------------------------

variable "name_prefix" {
  description = "Prefix for resource names. Defaults to var.name if not specified."
  type        = string
  default     = ""
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days for Lambda@Edge functions"
  type        = number
  default     = 7
}

variable "cloudfront_domains" {
  description = "List of CloudFront domain names (aliases) that will use SSO authentication. Used to generate ACS URLs for Identity Center."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default     = {}
}

variable "sign_authn_requests" {
  description = "Whether to sign SAML AuthnRequests. Set to false if the IDP metadata has WantAuthnRequestsSigned=false (default for AWS Identity Center)."
  type        = bool
  default     = false
}

variable "session_duration_hours" {
  description = "Lifetime of the SSO session cookie, in hours. Decoupled from the SAML assertion's short Conditions/notOnOrAfter window so long-running flows (e.g. multi-step booking tunnels) are not re-prompted mid-session. Assertion freshness is still enforced at login time."
  type        = number
  default     = 8

  validation {
    condition     = var.session_duration_hours > 0 && var.session_duration_hours <= 24
    error_message = "session_duration_hours must be between 1 and 24."
  }
}

variable "bypass_headers" {
  description = "Request headers letting a request through the protect Lambda without an SSO session, as { name = value }. Only for headers the viewer cannot forge, typically an x-amzn-waf-* header inserted by a WAF rule on an ACL that also blocks client-supplied x-amzn-waf-* headers: anywhere else, sending the header would skip the SSO."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for name in keys(var.bypass_headers) : name == lower(name)])
    error_message = "bypass_headers names must be lowercase: CloudFront hands Lambda@Edge lowercased header keys."
  }
}

variable "lambda_memory_size" {
  description = "Memory (MB) of each Lambda@Edge function. CPU scales with memory: SAML response validation in acs is the slowest step at 128 MB. Lambda@Edge caps viewer-request functions at 128 MB: above that, associate login, acs and metadata on origin-request (their /saml/* behaviors have caching disabled, so every request reaches them) with an origin request policy that forwards the Host header and the query string (e.g. Managed-AllViewer). protect gates cached behaviors before the cache and stays on viewer-request, hence 128 MB."
  type = object({
    login    = optional(number, 128)
    acs      = optional(number, 128)
    metadata = optional(number, 128)
    protect  = optional(number, 128)
  })
  default = {}

  validation {
    condition     = alltrue([for m in values(var.lambda_memory_size) : m >= 128 && m <= 10240])
    error_message = "lambda_memory_size values must be between 128 and 10240 MB."
  }

  validation {
    condition     = var.lambda_memory_size.protect == 128
    error_message = "protect runs on viewer-request, capped at 128 MB by Lambda@Edge."
  }
}

variable "name_id_format" {
  description = "NameID format requested from the IdP, and declared in the SP metadata: transient, persistent, emailAddress or unspecified. It must match the Subject format of the Identity Center application, which otherwise refuses the sign-in. The NameID value is used as the user's email (session cookie, logs), so emailAddress with Subject = $${user:email} is the usual choice."
  type        = string
  default     = "transient"

  validation {
    condition     = contains(["transient", "persistent", "emailAddress", "unspecified"], var.name_id_format)
    error_message = "name_id_format must be one of transient, persistent, emailAddress, unspecified."
  }
}

variable "cookie_domain" {
  description = "Domain of the session cookie, with its leading dot (e.g. \".preprod.example.com\"): one login then covers every protected host under it. Empty keeps a host-only cookie. Every host under the domain receives the cookie, protected or not."
  type        = string
  default     = ""

  validation {
    condition     = var.cookie_domain == "" || can(regex("^\\.[a-z0-9-]+(\\.[a-z0-9-]+)+$", var.cookie_domain))
    error_message = "cookie_domain must be empty or a lowercase domain with a leading dot, e.g. \".preprod.example.com\"."
  }
}

variable "cookie_name" {
  description = "Name of the session cookie. Two instances whose cookies can reach the same host (a host-only cookie under another instance's cookie_domain, or two instances on the same parent domain) need different names: each would otherwise reject, and overwrite, the other's cookie."
  type        = string
  default     = "sso_auth"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,64}$", var.cookie_name))
    error_message = "cookie_name must be 1 to 64 letters, digits, underscores or hyphens."
  }
}

variable "auth_host" {
  description = "Single host whose /saml/acs receives every assertion, so the Identity Center application needs one ACS URL whatever the number of protected hosts. Requires cookie_domain, and must sit under it and serve the /saml/* behaviors. Empty keeps the ACS on each requesting host (one ACS URL per host)."
  type        = string
  default     = ""

  validation {
    condition     = var.auth_host == "" || (var.cookie_domain != "" && endswith(var.auth_host, var.cookie_domain))
    error_message = "auth_host requires cookie_domain and must be a host under it."
  }
}

variable "host_roles" {
  description = "Per-host authorization, as { host = [role, ...] }: the IdP application roles (Microsoft Entra ID app roles, in the role_claim attribute of the assertion) of which a user needs one to get a session on the host; the ACS answers 403 otherwise. Hosts not listed accept any user the IdP signs in. The session token of a listed host is bound to it, so that a session of one host is refused on another, and the sso-check CloudFront Function refuses it: protect such hosts with the protect Lambda. Per-host session mode only (no cookie_domain): a parent-domain cookie would carry one host's session to the others."
  type        = map(list(string))
  default     = {}

  validation {
    condition     = length(var.host_roles) == 0 || var.cookie_domain == ""
    error_message = "host_roles requires the per-host session mode: leave cookie_domain (and auth_host) empty."
  }

  validation {
    condition     = alltrue([for host, roles in var.host_roles : host == lower(host) && length(roles) > 0])
    error_message = "host_roles: hosts must be lowercase and list at least one role."
  }
}

variable "role_claim" {
  description = "Name of the assertion attribute carrying the IdP application roles, read for host_roles. The default is the role claim of Microsoft Entra ID, sent for the app roles assigned to the user (directly or through a group)."
  type        = string
  default     = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
}
