<#
.SYNOPSIS
    Export a leaver's Azure and Entra access, then re-apply it to a replacement group.

.DESCRIPTION
    Export mode writes four CSVs for one user:
      azure-rbac.csv        Direct Azure RBAC assignments (active and PIM-eligible), all subscriptions and management groups
      entra-roles.csv       Entra directory roles (active and PIM-eligible)
      group-memberships.csv Groups the user is a direct member of, flagged if the target group can be nested into them
      owned-objects.csv     App registrations, service principals and groups the user owns
      manual-items.csv      Access that can't be copied automatically (Key Vault access policies,
                            Logic App API connections signed in as the user). Apply never reads this file.

    Review and edit the CSVs (delete rows to split access across several groups), then run Apply mode
    once per target group with the CSV folder for that group.

    Apply mode:
      - Azure RBAC   -> assigns each role to the target group at the same scope (eligible stays eligible)
      - Entra roles  -> assigns each role to the target group via PIM (group must be role-assignable)
      - Memberships  -> nests the target group into each group flagged CanNest = True
      - Owned objects-> adds each $OwnerUpns user as owner (Entra does not allow groups as owners)
    Set $DryRun = $true to preview. Every action and its result is written to apply-log.csv.

    Not covered (handle manually): billing roles, Key Vault access policies, Logic App API connections,
    DevOps service connections, anything signed in with the user's credentials.

.EXAMPLE
    Set the CONFIGURATION block below, then run:  ./Copy-LeaverAccess.ps1
#>
[CmdletBinding()]
param()

# =================================================================================================
# CONFIGURATION: edit these values before each run
# =================================================================================================

# 'Export' (Phase 1: read the leaver's access to CSV) or 'Apply' (Phase 3: copy CSV rows to a group)
$Mode = 'Apply'

# Tenant ID (GUID). Entra admin center > Overview > Tenant ID
$TenantId = 'f73c8cb7-bd87-4fb9-ba0c-28fde16f76c8'

# Folder for the CSVs. Export writes here; Apply reads from here. One folder per leaver/target group.
$Folder = './'

# --- Export only -----------------------------------------------------------------------------------
# UPN of the person leaving. Entra > Users > [user] > User principal name
$LeaverUpn = 'admin@MngEnvMCAP975016.onmicrosoft.com'

# --- Apply only ------------------------------------------------------------------------------------
# Object ID (GUID) of the replacement group. Entra > Groups > [group] > Object ID
# For Entra roles, the group must have been created with "Microsoft Entra roles can be assigned" = Yes
$TargetGroupId = '02c61079-7e87-41f9-b012-a4e4077a6457'

# Successors to add as owners of the leaver's apps, service principals and groups (groups can't be owners)
$OwnerUpns = @('admin@MngEnvMCAP975016.onmicrosoft.com')

# $true = show what Apply would change without changing anything. Set to $false to make the changes.
$DryRun = $false

# =================================================================================================

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$graph = 'https://graph.microsoft.com/v1.0'
$graphScopes = @(
    'User.Read.All',
    'Group.ReadWrite.All',
    'Application.ReadWrite.All',
    'RoleManagement.ReadWrite.Directory'
)

function Get-Prop {
    # Read a property without tripping StrictMode when it doesn't exist.
    param($Object, [string]$Name)

    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Get-GraphAll {
    param([Parameter(Mandatory)][string]$Uri)

    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $response = Invoke-MgGraphRequest -Method GET -Uri $Uri
        foreach ($item in $response.value) { $items.Add($item) }
        $Uri = $response['@odata.nextLink']
    }
    return $items
}

function Add-GraphRef {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$ObjectId
    )

    $body = @{ '@odata.id' = "$graph/directoryObjects/$ObjectId" } | ConvertTo-Json
    Invoke-MgGraphRequest -Method POST -Uri $Uri -Body $body -ContentType 'application/json' | Out-Null
}

function Get-ErrorText {
    # Graph puts the real reason in ErrorDetails; the exception text only says "BadRequest".
    param([Parameter(Mandatory)]$ErrorRecord)

    # StrictMode throws on properties of $null, so check each level before reading it.
    if ($null -ne $ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        $detail = $ErrorRecord.ErrorDetails.Message
        try {
            $parsed = $detail | ConvertFrom-Json
            if ($parsed.PSObject.Properties['error'] -and $parsed.error.PSObject.Properties['message']) {
                return $parsed.error.message
            }
        }
        catch { }
        return $detail
    }
    return $ErrorRecord.Exception.Message
}

function Write-Log {
    param([string]$Category, [string]$Target, [string]$Action, [string]$Result)

    $script:log.Add([pscustomobject]@{
        Time     = (Get-Date).ToString('s')
        Category = $Category
        Target   = $Target
        Action   = $Action
        Result   = $Result
    })
    Write-Host ("[{0}] {1} | {2} | {3}" -f $Category, $Target, $Action, $Result)
}

# --- Connect -------------------------------------------------------------------------------------
Connect-AzAccount -Tenant $TenantId | Out-Null
Connect-MgGraph -TenantId $TenantId -Scopes $graphScopes -NoWelcome

if ($Mode -eq 'Export') {
    if (-not $LeaverUpn) { throw 'Export mode needs -LeaverUpn.' }
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null

    $user = Invoke-MgGraphRequest -Method GET -Uri "$graph/users/$($LeaverUpn)?`$select=id,userPrincipalName"
    $userId = $user.id
    Write-Host "Leaver: $LeaverUpn ($userId)"

    # --- Azure RBAC: direct assignments only (group-based access is captured via memberships) ---
    $rbac = @{}
    $scopes = [System.Collections.Generic.List[string]]::new()
    foreach ($mg in Get-AzManagementGroup) { $scopes.Add($mg.Id) }
    $subscriptions = Get-AzSubscription -TenantId $TenantId
    foreach ($sub in $subscriptions) { $scopes.Add("/subscriptions/$($sub.Id)") }

    foreach ($sub in $subscriptions) {
        Set-AzContext -SubscriptionId $sub.Id -Tenant $TenantId | Out-Null
        try {
            foreach ($ra in Get-AzRoleAssignment -ObjectId $userId) {
                $key = "$($ra.Scope)|$($ra.RoleDefinitionId)|Active"
                $rbac[$key] = [pscustomobject]@{
                    Scope              = $ra.Scope
                    RoleDefinitionName = $ra.RoleDefinitionName
                    RoleDefinitionId   = $ra.RoleDefinitionId
                    AssignmentType     = 'Active'
                }
            }
        }
        catch {
            Write-Warning "RBAC read failed for subscription $($sub.Name): $($_.Exception.Message)"
        }
    }

    foreach ($scope in $scopes) {
        if ($scope -like '/providers/Microsoft.Management/*') {
            try {
                foreach ($ra in Get-AzRoleAssignment -Scope $scope -ObjectId $userId) {
                    $key = "$($ra.Scope)|$($ra.RoleDefinitionId)|Active"
                    $rbac[$key] = [pscustomobject]@{
                        Scope              = $ra.Scope
                        RoleDefinitionName = $ra.RoleDefinitionName
                        RoleDefinitionId   = $ra.RoleDefinitionId
                        AssignmentType     = 'Active'
                    }
                }
            }
            catch {
                Write-Warning "RBAC read failed for $($scope): $($_.Exception.Message)"
            }
        }

        try {
            $eligible = Get-AzRoleEligibilitySchedule -Scope $scope -Filter "principalId eq '$userId'"
            foreach ($es in $eligible) {
                $roleId = ($es.RoleDefinitionId -split '/')[-1]
                $key = "$($es.Scope)|$roleId|Eligible"
                $rbac[$key] = [pscustomobject]@{
                    Scope              = $es.Scope
                    RoleDefinitionName = $es.RoleDefinitionDisplayName
                    RoleDefinitionId   = $roleId
                    AssignmentType     = 'Eligible'
                }
            }
        }
        catch {
            Write-Warning "PIM eligibility read failed for $($scope): $($_.Exception.Message)"
        }
    }

    # Keys use the assignment's own scope, so inherited copies seen from child scopes collapse to one row.
    $rbac.Values | Sort-Object Scope, RoleDefinitionName |
        Export-Csv -Path (Join-Path $Folder 'azure-rbac.csv') -NoTypeInformation

    # --- Entra directory roles -----------------------------------------------------------------
    $entraRoles = @{}
    $eligibleUri = "$graph/roleManagement/directory/roleEligibilitySchedules" +
        "?`$filter=principalId eq '$userId'&`$expand=roleDefinition"
    foreach ($r in Get-GraphAll -Uri $eligibleUri) {
        $entraRoles["$($r.roleDefinitionId)|$($r.directoryScopeId)"] = [pscustomobject]@{
            RoleName         = $r.roleDefinition.displayName
            RoleDefinitionId = $r.roleDefinitionId
            DirectoryScopeId = $r.directoryScopeId
            AssignmentType   = 'Eligible'
        }
    }

    $activeUri = "$graph/roleManagement/directory/roleAssignments" +
        "?`$filter=principalId eq '$userId'&`$expand=roleDefinition"
    foreach ($r in Get-GraphAll -Uri $activeUri) {
        $key = "$($r.roleDefinitionId)|$($r.directoryScopeId)"
        if (-not $entraRoles.ContainsKey($key)) {
            $entraRoles[$key] = [pscustomobject]@{
                RoleName         = $r.roleDefinition.displayName
                RoleDefinitionId = $r.roleDefinitionId
                DirectoryScopeId = $r.directoryScopeId
                AssignmentType   = 'Active'
            }
        }
    }
    $entraRoles.Values | Sort-Object RoleName |
        Export-Csv -Path (Join-Path $Folder 'entra-roles.csv') -NoTypeInformation

    # --- Group memberships ---------------------------------------------------------------------
    $groupsUri = "$graph/users/$userId/memberOf/microsoft.graph.group" +
        '?$select=id,displayName,groupTypes,securityEnabled,isAssignableToRole,onPremisesSyncEnabled,membershipRule'
    Get-GraphAll -Uri $groupsUri | ForEach-Object {
        $isM365 = $_.groupTypes -contains 'Unified'
        $isDynamic = [bool]$_.membershipRule
        $isSynced = [bool]$_.onPremisesSyncEnabled
        $canNest = $_.securityEnabled -and -not $isM365 -and -not $_.isAssignableToRole -and
            -not $isDynamic -and -not $isSynced
        [pscustomobject]@{
            GroupId            = $_.id
            DisplayName        = $_.displayName
            IsM365             = $isM365
            IsRoleAssignable   = [bool]$_.isAssignableToRole
            IsDynamic          = $isDynamic
            IsSyncedFromOnPrem = $isSynced
            CanNest            = $canNest
        }
    } | Sort-Object DisplayName |
        Export-Csv -Path (Join-Path $Folder 'group-memberships.csv') -NoTypeInformation

    # --- Owned objects -------------------------------------------------------------------------
    Get-GraphAll -Uri "$graph/users/$userId/ownedObjects?`$select=id,displayName" | ForEach-Object {
        [pscustomobject]@{
            ObjectId    = $_.id
            DisplayName = $_.displayName
            ObjectType  = ($_.'@odata.type' -replace '#microsoft.graph.', '')
        }
    } | Sort-Object ObjectType, DisplayName |
        Export-Csv -Path (Join-Path $Folder 'owned-objects.csv') -NoTypeInformation

    # --- Manual items: reported only, never applied ----------------------------------------------
    $manual = [System.Collections.Generic.List[object]]::new()
    foreach ($sub in $subscriptions) {
        try {
            Set-AzContext -SubscriptionId $sub.Id -Tenant $TenantId | Out-Null
        }
        catch {
            Write-Warning "Couldn't switch to subscription $($sub.Name): $(Get-ErrorText $_)"
            continue
        }

        # Key Vault access policies (vaults on the Azure RBAC model are already covered by azure-rbac.csv)
        try {
            foreach ($vault in @(Get-AzResource -ResourceType 'Microsoft.KeyVault/vaults' -ExpandProperties)) {
                $props = Get-Prop $vault 'Properties'
                if (Get-Prop $props 'enableRbacAuthorization') { continue }
                foreach ($policy in @(Get-Prop $props 'accessPolicies')) {
                    if ($null -eq $policy -or (Get-Prop $policy 'objectId') -ne $userId) { continue }
                    $permissions = Get-Prop $policy 'permissions'
                    $parts = foreach ($area in 'keys', 'secrets', 'certificates', 'storage') {
                        $list = @(Get-Prop $permissions $area) | Where-Object { $_ }
                        if ($list) { "$($area): $($list -join ',')" }
                    }
                    $manual.Add([pscustomobject]@{
                        Category     = 'KeyVaultAccessPolicy'
                        Resource     = $vault.Name
                        Subscription = $sub.Name
                        ResourceId   = $vault.ResourceId
                        Detail       = ($parts -join '; ')
                        SuggestedFix = 'Key vault > Access policies > Create: same permissions for the successor or group. ' +
                            'Better: Access configuration > Azure RBAC, then assign Key Vault roles to the group.'
                    })
                }
            }
        }
        catch {
            Write-Warning "Key Vault read failed for subscription $($sub.Name): $(Get-ErrorText $_)"
        }

        # Logic App / Power Platform API connections authorized as the leaver
        try {
            foreach ($conn in @(Get-AzResource -ResourceType 'Microsoft.Web/connections' -ExpandProperties)) {
                $props = Get-Prop $conn 'Properties'
                $authenticatedAs = Get-Prop (Get-Prop $props 'authenticatedUser') 'name'
                $displayName = Get-Prop $props 'displayName'
                if ($authenticatedAs -ne $LeaverUpn -and $displayName -ne $LeaverUpn) { continue }
                $api = Get-Prop (Get-Prop $props 'api') 'displayName'
                $manual.Add([pscustomobject]@{
                    Category     = 'LogicAppConnection'
                    Resource     = $conn.Name
                    Subscription = $sub.Name
                    ResourceId   = $conn.ResourceId
                    Detail       = "Connector: $api; signed in as: $(if ($authenticatedAs) { $authenticatedAs } else { $displayName })"
                    SuggestedFix = 'API connection > Edit API connection > Authorize as a service account, ' +
                        'or switch the Logic App to a managed identity connection.'
                })
            }
        }
        catch {
            Write-Warning "API connection read failed for subscription $($sub.Name): $(Get-ErrorText $_)"
        }
    }

    $manualFile = Join-Path $Folder 'manual-items.csv'
    if (Test-Path $manualFile) { Remove-Item $manualFile }
    if ($manual.Count -gt 0) {
        $manual | Sort-Object Category, Resource | Export-Csv -Path $manualFile -NoTypeInformation
        Write-Host "$($manual.Count) manual items written to $manualFile" -ForegroundColor Yellow
    }
    else {
        Write-Host 'No Key Vault access policies or API connections found for the leaver.' -ForegroundColor Green
    }
    Write-Host 'Not scanned (check manually): billing roles, Azure DevOps service connections.'

    Write-Host "Export complete: $Folder"
    return
}

# --- Apply ---------------------------------------------------------------------------------------
if (-not $TargetGroupId) { throw 'Apply mode needs -TargetGroupId.' }
$script:log = [System.Collections.Generic.List[object]]::new()

$group = Invoke-MgGraphRequest -Method GET -Uri "$graph/groups/$($TargetGroupId)?`$select=id,displayName,isAssignableToRole"
Write-Host "Target group: $($group.displayName) ($($group.id))"

# Azure RBAC
$rbacFile = Join-Path $Folder 'azure-rbac.csv'
if (Test-Path $rbacFile) {
    foreach ($row in Import-Csv $rbacFile) {
        $target = "$($row.RoleDefinitionName) @ $($row.Scope)"
        if ($DryRun) { Write-Log 'DryRun' $target "Assign $($row.AssignmentType) to group" 'Would change (DryRun = $true)'; continue }
        try {
            if ($row.AssignmentType -eq 'Eligible') {
                New-AzRoleEligibilityScheduleRequest -Name (New-Guid).Guid -Scope $row.Scope `
                    -PrincipalId $group.id -RoleDefinitionId "$($row.Scope)/providers/Microsoft.Authorization/roleDefinitions/$($row.RoleDefinitionId)" `
                    -RequestType AdminAssign -ScheduleInfoStartDateTime (Get-Date).ToUniversalTime() `
                    -ExpirationType NoExpiration | Out-Null
            }
            else {
                New-AzRoleAssignment -ObjectId $group.id -RoleDefinitionId $row.RoleDefinitionId `
                    -Scope $row.Scope -ObjectType Group | Out-Null
            }
            Write-Log 'AzureRBAC' $target "Assign $($row.AssignmentType)" 'OK'
        }
        catch {
            $message = Get-ErrorText $_
            $result = if ($message -match 'exists') { 'Already assigned' } else { "FAILED: $message" }
            Write-Log 'AzureRBAC' $target "Assign $($row.AssignmentType)" $result
        }
    }
}

# Entra roles
$entraFile = Join-Path $Folder 'entra-roles.csv'
if (Test-Path $entraFile) {
    $entraRows = @(Import-Csv $entraFile)
    if ($entraRows.Count -gt 0 -and -not $group.isAssignableToRole) {
        Write-Warning 'Target group is not role-assignable; skipping Entra roles. Create a new group with "Microsoft Entra roles can be assigned" = Yes.'
        foreach ($row in $entraRows) {
            Write-Log 'EntraRole' "$($row.RoleName) @ $($row.DirectoryScopeId)" "Assign $($row.AssignmentType)" `
                'SKIPPED: target group is not role-assignable'
        }
    }
    else {
        foreach ($row in $entraRows) {
            $target = "$($row.RoleName) @ $($row.DirectoryScopeId)"
            if ($DryRun) { Write-Log 'DryRun' $target "Assign $($row.AssignmentType) to group" 'Would change (DryRun = $true)'; continue }
            $endpoint = if ($row.AssignmentType -eq 'Eligible') { 'roleEligibilityScheduleRequests' } else { 'roleAssignmentScheduleRequests' }
            $body = @{
                action           = 'adminAssign'
                principalId      = $group.id
                roleDefinitionId = $row.RoleDefinitionId
                directoryScopeId = $row.DirectoryScopeId
                justification    = 'Leaver access transfer'
                scheduleInfo     = @{
                    startDateTime = (Get-Date).ToUniversalTime().ToString('o')
                    expiration    = @{ type = 'noExpiration' }
                }
            } | ConvertTo-Json -Depth 5
            try {
                Invoke-MgGraphRequest -Method POST -Uri "$graph/roleManagement/directory/$endpoint" `
                    -Body $body -ContentType 'application/json' | Out-Null
                Write-Log 'EntraRole' $target "Assign $($row.AssignmentType)" 'OK'
            }
            catch {
                $message = Get-ErrorText $_
                $result = if ($message -match 'already exist') { 'Already assigned' } else { "FAILED: $message" }
                Write-Log 'EntraRole' $target "Assign $($row.AssignmentType)" $result
            }
        }
    }
}

# Group memberships (nest target group where Entra allows it)
$groupFile = Join-Path $Folder 'group-memberships.csv'
if (Test-Path $groupFile) {
    foreach ($row in Import-Csv $groupFile) {
        if ($row.CanNest -ne 'True') {
            Write-Log 'Membership' $row.DisplayName 'Nest group' 'SKIPPED: add successors directly (M365, role-assignable, dynamic or synced group)'
            continue
        }
        if ($DryRun) { Write-Log 'DryRun' $row.DisplayName 'Nest target group as member' 'Would change (DryRun = $true)'; continue }
        try {
            Add-GraphRef -Uri "$graph/groups/$($row.GroupId)/members/`$ref" -ObjectId $group.id
            Write-Log 'Membership' $row.DisplayName 'Nest group' 'OK'
        }
        catch {
            $message = Get-ErrorText $_
            $result = if ($message -match 'already exist') { 'Already a member' } else { "FAILED: $message" }
            Write-Log 'Membership' $row.DisplayName 'Nest group' $result
        }
    }
}

# Owned objects (owners must be users or service principals, not groups)
$ownedFile = Join-Path $Folder 'owned-objects.csv'
if ((Test-Path $ownedFile) -and $OwnerUpns.Count -gt 0) {
    $ownerIds = foreach ($upn in $OwnerUpns) {
        (Invoke-MgGraphRequest -Method GET -Uri "$graph/users/$($upn)?`$select=id").id
    }
    $collection = @{ application = 'applications'; servicePrincipal = 'servicePrincipals'; group = 'groups' }
    foreach ($row in Import-Csv $ownedFile) {
        $label = "$($row.DisplayName) [$($row.ObjectType)]"
        if ($row.ObjectType -like 'agentIdentity*') {
            Write-Log 'Ownership' $label 'Add owners' `
                'SKIPPED: manual - Entra Agent ID object, reassign owner/sponsor in Entra admin center (Agent ID)'
            continue
        }
        if (-not $collection.ContainsKey($row.ObjectType)) {
            Write-Log 'Ownership' $label 'Add owners' "SKIPPED: manual - unsupported type $($row.ObjectType)"
            continue
        }

        $ownersUri = "$graph/$($collection[$row.ObjectType])/$($row.ObjectId)/owners"
        try {
            $currentOwners = @(Get-GraphAll -Uri "$($ownersUri)?`$select=id" | ForEach-Object { $_.id })
        }
        catch {
            Write-Log 'Ownership' $label 'Read current owners' "FAILED: $(Get-ErrorText $_)"
            continue
        }

        foreach ($ownerId in $ownerIds) {
            if ($currentOwners -contains $ownerId) {
                Write-Log 'Ownership' $label "Add owner $ownerId" 'Already an owner'
                continue
            }
            if ($DryRun) { Write-Log 'DryRun' $label "Add owner $ownerId" 'Would change (DryRun = $true)'; continue }
            try {
                Add-GraphRef -Uri "$ownersUri/`$ref" -ObjectId $ownerId
                Write-Log 'Ownership' $label "Add owner $ownerId" 'OK'
            }
            catch {
                $message = Get-ErrorText $_
                $result = if ($message -match 'already exist') { 'Already an owner' } else { "FAILED: $message" }
                Write-Log 'Ownership' $label "Add owner $ownerId" $result
            }
        }
    }
}
elseif (Test-Path $ownedFile) {
    Write-Warning 'Owned objects found but `$OwnerUpns is empty; ownership not transferred.'
}

$logFile = Join-Path $Folder 'apply-log.csv'
$script:log | Export-Csv -Path $logFile -NoTypeInformation

$failedCount = @($script:log | Where-Object { $_.Result -like 'FAILED*' }).Count
$skippedCount = @($script:log | Where-Object { $_.Result -like 'SKIPPED*' }).Count

Write-Host ''
Write-Host "Apply complete. Log: $logFile"
if ($failedCount + $skippedCount -gt 0) {
    Write-Host "$failedCount failed, $skippedCount skipped (manual). Filter the Result column in the log." -ForegroundColor Yellow
}
else {
    Write-Host 'No failed or skipped items.' -ForegroundColor Green
}
