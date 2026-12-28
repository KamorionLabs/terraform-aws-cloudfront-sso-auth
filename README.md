# terraform-aws-cloudfront-sso-auth

Protect CloudFront distributions with AWS IAM Identity Center (SSO) or Microsoft Entra ID over SAML, without Cognito. The session check runs in a **CloudFront Function** or a **Lambda@Edge**, the SAML flow (`/saml/login`, `/saml/acs`, `/saml/metadata.xml`) in Lambda@Edge.

## How it works

1. A request reaches a protected behavior. The session check verifies the signed session cookie (HMAC-SHA256).
2. Without a valid session, the user is sent to Identity Center: through `/saml/login` (CloudFront Function) or directly (Lambda@Edge `protect`).
3. Identity Center POSTs the SAML assertion to `/saml/acs`, which validates it, sets the session cookie and sends the user back to the original URL.

Passive static assets (`GET`/`HEAD` on an image, font, stylesheet or media extension) are served without a session, so an expired cookie never breaks a page with a redirect to the login portal. Scripts, data and markup always stay gated.

## Choosing the session check

| | CloudFront Function `sso-check` | Lambda@Edge `protect` |
|---|---|---|
| Attach with | `function_association` (viewer-request) | `lambda_function_association` (viewer-request) |
| Behavior already has CloudFront Functions | yes (beside them, or composed into one) | **no**: AWS forbids mixing both kinds in viewer events |
| Behavior already has a viewer-request Lambda@Edge | no | no: check the session in that Lambda instead (see below) |
| Login redirect | `/saml/login` on the same host (login Lambda) | straight to Identity Center |
| `bypass_headers` (WAF-trusted requests) | no | yes |
| Cost and latency | sub-millisecond, cheapest | a Lambda@Edge invocation per request |

Default to the CloudFront Function; use `protect` when you need `bypass_headers`.

## Usage

### 1. Identity Center application (management account)

```hcl
module "identity_center_app" {
  source  = "KamorionLabs/cloudfront-sso-auth/aws//modules/identity-center-app"
  version = "~> 1.4"

  providers = { aws = aws.management }

  application_name      = "myapp-staging"
  application_start_url = "https://app.staging.example.com"
  assigned_group_names  = ["Developers", "QA"] # or assigned_groups / assigned_users (IDs), assigned_user_names
}
```

Then, in the Identity Center console, download the application's **IAM Identity Center SAML metadata file** (Actions → Edit configuration) as `idp-metadata.xml`.

### 2. SSO module (workload account)

```hcl
module "sso" {
  source  = "KamorionLabs/cloudfront-sso-auth/aws"
  version = "~> 1.4"

  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1 # Lambda@Edge lives in us-east-1
  }

  name               = "myapp-staging"
  saml_audience      = "myapp-staging-cloudfront"
  idp_metadata       = file("${path.module}/idp-metadata.xml")
  cloudfront_domains = ["app.staging.example.com"]
}
```

OpenTofu does not query the Terraform registry: use `source = "git::https://github.com/KamorionLabs/terraform-aws-cloudfront-sso-auth.git?ref=v1.5.0"` instead. The Lambda package is built during the apply, when its sources or configuration change: Node.js, npm and python3 must be available there.

### 3. Distribution

The SAML endpoints, each on its own behavior (caching disabled, query string forwarded):

```hcl
ordered_cache_behavior {
  path_pattern    = "/saml/acs"
  allowed_methods = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
  # ...
  lambda_function_association {
    event_type   = "viewer-request"
    lambda_arn   = module.sso.lambda_acs_arn
    include_body = true # the SAML assertion is POSTed
  }
}

# Same pattern, GET/HEAD, include_body = false:
#   /saml/login        -> module.sso.lambda_login_arn    (needed with the CloudFront Function)
#   /saml/metadata.xml -> module.sso.lambda_metadata_arn
```

Then the session check on `default_cache_behavior` and **every** protected `ordered_cache_behavior`, either:

**A. CloudFront Function**

```hcl
function_association {
  event_type   = "viewer-request"
  function_arn = module.sso.sso_check_function_arn
}
```

**B. Lambda@Edge**

```hcl
lambda_function_association {
  event_type   = "viewer-request"
  lambda_arn   = module.sso.lambda_protect_arn
  include_body = false
}
```

`module.sso.cloudfront_behaviors` returns the CloudFront Function association and the three SAML behaviors as a map, ready to merge into your own.

### 4. Finish the Identity Center application

- **ACS URL**: `https://<host>/saml/acs` (one per protected host, or the single `auth_host`, see below); **SAML audience**: `saml_audience`. `sp_metadata_xml` is the ready-to-upload SP metadata.
- **Attribute mappings**: Subject = `${user:email}`, in the format of `name_id_format` (`transient` by default, or set `name_id_format = "emailAddress"`). A mismatch makes Identity Center answer "No access".

## Microsoft Entra ID as the IdP

The Lambdas speak plain SAML 2.0, so an Entra ID enterprise application works in place of Identity Center, with no SCIM sync in between. Module side, three settings change:

```hcl
saml_audience  = "https://sso.staging.example.com/saml/metadata.xml" # Entra identifier
name_id_format = "emailAddress"
idp_metadata   = data.http.entra_metadata.response_body
```

```hcl
data "http" "entra_metadata" {
  url = "https://login.microsoftonline.com/<tenant_id>/federationmetadata/2007-06/federationmetadata.xml?appid=<client_id>"
}
```

- **`name_id_format = "emailAddress"`**: Entra honors the format of the request, and with `transient` it sends a random NameID instead of the user. The NameID is the user principal name by default.
- **`saml_audience`** is the application's **Identifier (Entity ID)**. Entra only accepts identifiers on a verified domain of the tenant (`https://<host under a verified domain>/...`, `api://`), not a bare string such as `myapp-staging`. It is only an identifier: the host does not need to exist.
- **Reply URL**: `https://<auth_host or host>/saml/acs`. One application can carry several identifiers and reply URLs: one module instance per pair (several environments, or instances with different cookie domains). Entra matches the request issuer (`saml_audience`) against the identifiers.
- **Assignment**: set `app_role_assignment_required = true` on the service principal and assign groups. Entra only honors **direct** members of an assigned group (nested groups are ignored).
- **Signing certificate**: create it with `azuread_service_principal_token_signing_certificate`, then make it the active one (`az ad sp update --id <object_id> --set preferredTokenSigningKeyThumbprint=<thumbprint>`). When it rotates, the metadata changes and the next apply rebuilds the Lambdas.

```hcl
resource "azuread_application" "sso" {
  display_name    = "myapp-staging-sso"
  template_id     = "8adf8e6e-67b2-4cf2-a259-e3dc5476c621" # non-gallery application
  identifier_uris = ["https://sso.staging.example.com/saml/metadata.xml"]

  web {
    redirect_uris = ["https://sso.staging.example.com/saml/acs"]
  }

  app_role {
    id                   = uuidv5("url", "urn:user")
    value                = "user"
    display_name         = "User"
    description          = "User"
    allowed_member_types = ["User"]
  }
}

resource "azuread_service_principal" "sso" {
  client_id                     = azuread_application.sso.client_id
  use_existing                  = true
  app_role_assignment_required  = true
  preferred_single_sign_on_mode = "saml"
}

resource "azuread_app_role_assignment" "developers" {
  app_role_id         = azuread_application.sso.app_role_ids["user"]
  principal_object_id = "<group object id>"
  resource_object_id  = azuread_service_principal.sso.object_id
}
```

## Options

### One login for many hosts (`cookie_domain`, `auth_host`)

By default the cookie is host-only and every host is its own ACS URL. With a common parent domain, one login and one ACS URL cover them all:

```hcl
cookie_domain = ".preprod.example.com"    # cookie sent to every host under it
auth_host     = "sso.preprod.example.com" # the only ACS URL
```

`auth_host` must serve the `/saml/*` behaviors. The cookie reaches every host under the domain, protected or not: pick the narrowest common parent.

Two instances whose cookies can reach the same host (for example a host-only instance on `tools.example.com` next to one with `cookie_domain = ".example.com"`) must set different `cookie_name` values, or each rejects and overwrites the other's session.

### WAF-trusted requests (`bypass_headers`, Lambda@Edge only)

When a WAF already decides who is trusted (an IP allowlist), it can insert a header that lets the request through `protect` without a session:

```hcl
bypass_headers = { "x-amzn-waf-trusted" = "bypass" } # WAF insert_header "trusted"
```

AWS WAF prefixes inserted headers with `x-amzn-waf-` but does not strip one sent by the client: **the same ACL must block requests already carrying an `x-amzn-waf-*` header**, otherwise anyone can skip the SSO.

### One application, one group per host (`host_roles`, Lambda@Edge only)

An IdP application signs in every user assigned to it, and the module trusts any assertion it signs. To share one instance, and one distribution, between applications that each have their own users, give the IdP application one app role per application, assign each role to the group of that application, and map the hosts to the roles:

```hcl
host_roles = {
  "docs.example.com"  = ["docs"]
  "tools.example.com" = ["tools", "admin"]
}
```

Microsoft Entra ID sends the roles assigned to the user (directly or through a group) in the `role` claim of the assertion (`role_claim`). The ACS answers `403` to a user holding none of the roles of the host, and binds the session token of a listed host to that host: a session copied from `docs.example.com` is refused on `tools.example.com`. Hosts not listed accept any user the application signs in.

Per-host session mode only (no `cookie_domain`), and with the `protect` Lambda: the `sso-check` CloudFront Function does not know `host_roles` and refuses the bound tokens.

### Composing with an existing CloudFront Function

A behavior takes one function per event. Compose the check into the existing one (about 2 KB of the 10 KB limit):

```hcl
code = join("\n", [
  module.sso.sso_check_import_js, # imports first
  replace(file("my-function.js"), "async function handler(event) {", "async function myHandler(event) {"),
  module.sso.sso_check_library_js, # defines ssoCheck(event)
  "async function handler(event) {",
  "    return ssoCheck(event) || myHandler(event);",
  "}",
])
```

### Checking the session in your own Lambda@Edge

When a behavior already has a viewer-request Lambda@Edge (bot protection, say), verify the session inside it with `session_hmac_key` (sensitive), `saml_audience` and `session_cookie_name`, and redirect requests without a valid session to `saml_login_path?relay=<path and query>`. Token: `v1.<expiry epoch seconds>.<hex utf-8 email>.<hex HMAC-SHA256>`, the MAC covering `<audience>|v1.<expiry>.<email hex>` (`lambda/src/shared/utils/token.ts`). Let static assets through on the request line only (method, extension), never on a request header.

### Faster logins (`lambda_memory_size`)

At 128 MB, validating the signed assertion in `acs` takes about 2 s. `login`, `acs` and `metadata` can run on **origin-request** (their behaviors are not cached), where up to 10 240 MB is allowed:

```hcl
lambda_memory_size = { login = 1024, acs = 1024 }
```

Associate them with `event_type = "origin-request"` and an origin request policy forwarding `Host` and the query string (e.g. `Managed-AllViewer`). CloudFront rejects origin-request Lambda@Edge on VPC origins. `protect` stays on viewer-request at 128 MB.

## Inputs

| Name | Description | Default |
|------|-------------|---------|
| `name` | Name of the resources | required |
| `saml_audience` | SAML audience (SP entity ID) | required |
| `idp_metadata` | Identity Center SAML metadata XML | required |
| `cloudfront_domains` | Protected hosts (ACS URLs in per-host mode) | `[]` |
| `session_duration_hours` | Session lifetime, 1 to 24 | `8` |
| `cookie_domain` | Parent domain of the session cookie (leading dot); empty: host-only | `""` |
| `auth_host` | Single host receiving every assertion; requires `cookie_domain` | `""` |
| `cookie_name` | Session cookie name; must differ between instances whose cookies can reach the same host | `"sso_auth"` |
| `name_id_format` | NameID format requested: `transient`, `persistent`, `emailAddress`, `unspecified` | `"transient"` |
| `bypass_headers` | `{ name = value }` (lowercase) letting a request through `protect` without a session | `{}` |
| `host_roles` | `{ host = [role, ...] }`: IdP app roles required per host (per-host mode, `protect` only) | `{}` |
| `role_claim` | Assertion attribute carrying the app roles | Entra ID `role` claim |
| `lambda_memory_size` | Memory per function (`login`, `acs`, `metadata`, `protect`); above 128 MB needs origin-request | `{}` (128 MB) |
| `sign_authn_requests` | Sign the SAML AuthnRequests | `false` |
| `name_prefix` | Prefix of the resource names | `""` (`name`) |
| `log_retention_days` | CloudWatch log retention | `7` |
| `tags` | Tags | `{}` |

## Outputs

| Name | Description |
|------|-------------|
| `sso_check_function_arn` | CloudFront Function, viewer-request on protected behaviors |
| `sso_check_import_js`, `sso_check_library_js` | Pieces to compose the check into another function (library sensitive) |
| `lambda_protect_arn`, `lambda_login_arn`, `lambda_acs_arn`, `lambda_metadata_arn` | Lambda@Edge qualified ARNs |
| `cloudfront_behaviors` | Ready-made association and SAML behaviors |
| `saml_login_path`, `saml_acs_path`, `saml_metadata_path`, `saml_logout_path` | SAML paths |
| `saml_acs_urls`, `saml_metadata_urls`, `sp_metadata_xml` | Identity Center configuration |
| `saml_audience`, `saml_signing_certificate` (sensitive) | SP identity |
| `session_hmac_key` (sensitive), `session_cookie_name`, `session_cookie_domain` | Session check in your own code |
| `secrets_manager_arn` | Secret holding the SAML configuration |

Requirements: Terraform or OpenTofu >= 1.5; providers `aws` >= 5.0 (with an `aws.us_east_1` alias), `random`, `archive`, `null`, `tls`, `local`.

## Security

- Session cookies are signed with HMAC-SHA256, the MAC covering the SAML audience; `HttpOnly`, `Secure`, `SameSite=Lax`.
- The HMAC key is baked into the Lambda@Edge package and the CloudFront Function code (neither can read Secrets Manager at runtime): anyone allowed to read those functions can read it. Rotate it with `apply -replace=module.<name>.random_password.hmac_key` (everyone signs in again).
- `x-sso-user-email`, forwarded to the origin for authenticated requests, is always removed from the viewer request first.
- The static asset passthrough depends on the request line only (`GET`/`HEAD`, asset extension, no `;` path parameter), never on `Sec-Fetch-Dest` or any other client header.
- `/saml/login` and the ACS only follow same-site relay targets (no open redirect).
- With `host_roles`, the MAC of a listed host's token also covers the host (`<audience>@<host>`): a token is valid on the host it was issued for only.

## Upgrading

- **To 1.7.0**: the Lambda@Edge functions run on `nodejs24.x` (`nodejs22.x` reaches end of support on 2027-04-30), nothing to change. Their handlers are now `async`: from Node.js 24, Lambda refuses to run a handler taking a callback. The first apply publishes the four Lambdas once; sessions stay valid.
- **To 1.6.0**: nothing to change; `host_roles` is empty by default and tokens stay as they were.
- **To 1.5.0**: the Lambda code hash is now computed at plan time from the sources and the configuration, instead of read from the zip. A fresh checkout (CI runner) no longer plans a rebuild, a Lambda update and new Lambda@Edge associations on every run when nothing changed. The configuration reaches the build through environment variables, `.saml-config.json` is gone. The first apply publishes the Lambdas once (new hash) and destroys `local_file.saml_config`; the `archive` and `local` providers stay required for that apply. The apply now also needs `python3`, which zips the package.
- **To 1.4.2**: 1.4.1 passed the build directory to the build command relative to the root module instead of `lambda/` ("cp: target ... is not a directory"). Use 1.4.2 instead.
- **To 1.4.1**: fix for several instances in one configuration (`for_each`, or several module blocks): they shared one build directory, raced (failed `npm ci`, unreadable zip) or shipped one instance's configuration in another's Lambdas. Each instance now builds in `lambda/.build/<name>`. Re-apply every instance.
- **To 1.4.0**: nothing to change; `cookie_name` defaults to the previous `sso_auth`.
- **To 1.3.1**: security fix, nothing to change. Earlier 1.x versions let any request carrying `Sec-Fetch-Dest: image` through without a session: upgrade.
- **0.x to 1.0**: the cookie is signed instead of encrypted (everyone signs in again once); replace the `protect` association with `sso_check_function_arn` (or keep `protect`, which verifies the new cookie) and add the `/saml/login` behavior.

## Credits

Based on [Use IAM Identity Center (AWS SSO) to Protect your CloudFront](https://www.sls.guru/blog/use-iam-identity-center-aws-sso-to-protect-your-cloudfront-served-application) by Serverless Guru and [Cloudfront-Auth-IAM-Identity-Center](https://github.com/DanielMuller/Cloudfront-Auth-IAM-Identity-Center) by Daniel Muller.

## License

MIT. Maintained by [Kamorion](https://kamorion.com).
