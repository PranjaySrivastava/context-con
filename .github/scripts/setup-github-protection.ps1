<#
.SYNOPSIS
    Configures collaborator permissions and strict GitHub Branch Protection on yajas360/context-con.
.DESCRIPTION
    1. Invites @PranjaySrivastava and @gopal45-dev as collaborators with push access (required for CODEOWNERS enforcement).
    2. Protects `main` (and any specified branches) so:
       - Direct commits/pushes to main are blocked
       - All changes must go through Pull Requests
       - At least 1 approving review + Code Owner approval is required
       - Stale approvals are dismissed on new commits
       - "Automated Error Tester" and "CI Pipeline" checks must pass before merge
       - Admins are also bound by these rules (enforce_admins = true)
.PARAMETER Token
    GitHub Personal Access Token (classic `repo` scope, or fine-grained token with Administration: Read/Write).
.PARAMETER Branches
    Branches to protect (defaults to @("main")).
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Token,

    [string[]]$Branches = @("main")
)

$ErrorActionPreference = "Stop"
$Owner = "yajas360"
$Repo = "context-con"
$Collaborators = @("PranjaySrivastava", "gopal45-dev")

$Headers = @{
    Authorization          = "Bearer $Token"
    Accept                 = "application/vnd.github+json"
    "X-GitHub-Api-Version" = "2022-11-28"
}

Write-Host "1. Ensuring collaborators have push access (required for CODEOWNERS)..."
$collabBody = @{ permission = "push" } | ConvertTo-Json
foreach ($user in $Collaborators) {
    Invoke-RestMethod `
        -Method Put `
        -Uri "https://api.github.com/repos/$Owner/$Repo/collaborators/$user" `
        -Headers $Headers `
        -ContentType "application/json" `
        -Body $collabBody | Out-Null
    Write-Host "   Collaborator invitation/access ensured for @$user."
}

$protectionBody = @{
    required_status_checks           = @{
        strict   = $true
        contexts = @("Automated Error Tester", "CI Pipeline")
    }
    enforce_admins                   = $true
    required_pull_request_reviews    = @{
        dismiss_stale_reviews           = $true
        require_code_owner_reviews      = $true
        required_approving_review_count = 1
        require_last_push_approval      = $true
    }
    restrictions                     = $null
    required_linear_history          = $true
    allow_force_pushes               = $false
    allow_deletions                  = $false
    required_conversation_resolution = $true
} | ConvertTo-Json -Depth 5

foreach ($branch in $Branches) {
    Write-Host "2. Applying strict branch protection to '$branch'..."
    Invoke-RestMethod `
        -Method Put `
        -Uri "https://api.github.com/repos/$Owner/$Repo/branches/$branch/protection" `
        -Headers $Headers `
        -ContentType "application/json" `
        -Body $protectionBody | Out-Null
    Write-Host "   Branch protection enabled on '$branch'."
}

Write-Host "`nDone! Direct commits to protected branches are blocked, PRs + CI + Error Tester + Code Owner approvals are required."
