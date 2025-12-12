#Requires -Version 5.0

<#
.SYNOPSIS
    M365EntraHunter - Automated Entra Sign-In Log Analysis and Threat Detection Tool

.DESCRIPTION
    M365EntraHunter analyzes Microsoft Entra ID (Azure AD) interactive sign-in logs to detect
    suspicious activities, account compromises, and security threats. The tool processes CSV 
    exports or downloads logs directly via Microsoft Graph API, enriches IP data with VPN/proxy 
    detection, applies detection rules, and generates comprehensive Excel reports.

.PARAMETER CsvPath
    Path to a pre-exported Entra sign-in logs CSV file. If not provided, logs will be 
    downloaded via Microsoft Graph API.

.PARAMETER Days
    Number of days of sign-in logs to download via Graph API (1-30). Default is 7.
    Only applicable when not using -CsvPath.

.PARAMETER IncludeAuditLogs
    Download and include audit logs for all users in the report. This is an optional 
    advanced feature that queries directory audit logs.

.PARAMETER SkipIPLookup
    Skip IP intelligence enrichment (VPN/proxy/Tor detection). Use this to speed up 
    analysis or when API keys are not available.

.PARAMETER ConfigFile
    Path to JSON configuration file containing API keys and custom detection rules.

.PARAMETER OutputPath
    Custom output path for the Excel report. If not specified, auto-generates filename 
    with tenant name and timestamp.

.PARAMETER GenerateHTML
    Generate an additional HTML report alongside the Excel file.

.EXAMPLE
    .\M365EntraHunter.ps1 -CsvPath ".\SignInLogs.csv"
    Analyze a pre-downloaded CSV file with default settings.

.EXAMPLE
    .\M365EntraHunter.ps1 -Days 30 -IncludeAuditLogs
    Download 30 days of sign-in logs and audit logs via Graph API, then analyze.

.EXAMPLE
    .\M365EntraHunter.ps1 -CsvPath ".\logs.csv" -SkipIPLookup -OutputPath ".\Report.xlsx"
    Analyze CSV without IP lookups and save to specific location.

.EXAMPLE
    .\M365EntraHunter.ps1 -ConfigFile ".\config.json" -Days 14
    Use custom configuration file for API keys and rules, download 14 days of logs.

.NOTES
    Author: M365EntraHunter Project
    Version: 1.0.0
    Requires: PowerShell 5.0+, ImportExcel module, Microsoft.Graph.Authentication module (for Graph download)
    
.LINK
    https://github.com/yourusername/M365EntraHunter
#>

[CmdletBinding(DefaultParameterSetName = 'CSV')]
param(
    [Parameter(Mandatory = $false, ParameterSetName = 'CSV')]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$CsvPath,
    
    [Parameter(Mandatory = $false, ParameterSetName = 'Graph')]
    [ValidateRange(1, 30)]
    [int]$Days = 30,
    
    [Parameter(Mandatory = $false)]
    [switch]$IncludeAuditLogs,
    
    [Parameter(Mandatory = $false)]
    [switch]$SkipIPLookup,
    
    [Parameter(Mandatory = $false)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$ConfigFile,
    
    [Parameter(Mandatory = $false)]
    [ValidateScript({
            # Allow empty (will be auto-generated)
            if ([string]::IsNullOrWhiteSpace($_)) { return $true }
        
            # If path exists, it must not be a read-only file
            if (Test-Path $_ -PathType Leaf) {
                $file = Get-Item $_
                if ($file.IsReadOnly) {
                    throw "Output file is read-only: $_"
                }
            }
        
            return $true
        })]
    [string]$OutputPath,
    
    [Parameter(Mandatory = $false)]
    [switch]$GenerateHTML
)

#region Configuration and Embedded Resources

# Embedded default detection rules (JSON format)
# 
# DETECTION RULE SYSTEM USAGE:
# ----------------------------
# Rules are defined in JSON format with the following structure:
#
# Simple Field-Based Rule Example:
# {
#   "id": "VPN-001",
#   "name": "VPN Connection Detected",
#   "severity": "Medium",
#   "description": "User authenticated from VPN IP address",
#   "enabled": true,
#   "conditions": {
#     "operator": "AND",
#     "rules": [
#       { "field": "VPN_Detected", "operator": "equals", "value": true },
#       { "field": "Status", "operator": "equals", "value": "Success" }
#     ]
#   }
# }
#
# To enable detection rules:
# 1. Set "enabled": true in the rule definition
# 2. Implement rule evaluation logic in Invoke-ThreatDetection function
# 3. Rules will automatically flag matching log entries
#
# Future versions will include:
# - Cross-event correlation (impossible travel, session hijacking)
# - Brute force detection
# - Anomaly detection
# - Custom rule execution engine
#
$script:DefaultRulesJSON = @'
{
  "rules": [
    {
      "id": "FOREIGN-001",
      "name": "Foreign Sign-In Success",
      "severity": "Medium",
      "description": "Successful Sign-ins from outside of the United States",
      "enabled": true,
      "group": true,
      "groupBy": ["UserPrincipalName", "Location"],
      "conditions": {
        "operator": "AND",
        "rules": [
          { "field": "Location", "operator": "notContains", "value": ", US" },
          { "field": "Status", "operator": "equals", "value": "Success" }
        ]
      }
    }
  ]
}
'@

# Hardcoded API keys (INTERNAL VERSION ONLY - Remove for public GitHub release)
$script:HardcodedApiKeys = @{
    VPNAPI = @()  # Add your keys here: @('key1', 'key2', 'key3')
}

# Field mappings for CSV normalization
$script:FieldMappings = @{
    'Date (UTC)'                        = 'CreatedDateTime'
    'CreatedDateTime'                   = 'CreatedDateTime'
    'IP address'                        = 'IPAddress'
    'IpAddress'                         = 'IPAddress'
    'User principal name'               = 'UserPrincipalName'
    'UserPrincipalName'                 = 'UserPrincipalName'
    'Username'                          = 'UserPrincipalName'
    'User'                              = 'UserDisplayName'
    'User agent'                        = 'UserAgent'
    'UserAgent'                         = 'UserAgent'
    'Application'                       = 'AppDisplayName'
    'appDisplayName'                    = 'AppDisplayName'
    'Status'                            = 'Status'
    'Location'                          = 'Location'
    'Operating System'                  = 'DeviceOS'
    'Browser'                           = 'Browser'
    'Client app'                        = 'ClientAppUsed'
    'Multifactor authentication result' = 'Multifactor authentication result'
    'Authentication requirement'        = 'Authentication requirement'
    'Sign-in error code'                = 'Sign-in error code'
    'Failure reason'                    = 'Failure reason'
    'Session ID'                        = 'Session ID'
    'Conditional Access'                = 'Conditional Access'
    'Autonomous system number'          = 'Autonomous system number'
}

# Helper function to normalize field names for fuzzy matching
function Get-NormalizedFieldName {
    <#
    .SYNOPSIS
        Normalizes field name by removing extra spaces and converting to lowercase
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )
    
    if ([string]::IsNullOrWhiteSpace($FieldName)) {
        return ''
    }
    
    # Trim leading/trailing spaces, collapse multiple spaces to single space, convert to lowercase
    $normalized = $FieldName.Trim() -replace '\s+', ' '
    return $normalized.ToLower()
}

# Helper function to find mapped field name with fuzzy matching
function Get-MappedFieldName {
    <#
    .SYNOPSIS
        Returns mapped field name using normalized fuzzy matching
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )
    
    $normalizedInput = Get-NormalizedFieldName -FieldName $FieldName
    
    if ([string]::IsNullOrWhiteSpace($normalizedInput)) {
        return $FieldName
    }
    
    # Try exact match first (case-sensitive)
    if ($script:FieldMappings.ContainsKey($FieldName)) {
        return $script:FieldMappings[$FieldName]
    }
    
    # Try normalized fuzzy match
    foreach ($key in $script:FieldMappings.Keys) {
        $normalizedKey = Get-NormalizedFieldName -FieldName $key
        if ($normalizedKey -eq $normalizedInput) {
            return $script:FieldMappings[$key]
        }
    }
    
    # No mapping found, return original
    return $FieldName
}

# Fields to exclude from trimmed view
$script:ExcludedFields = @(
    'Request ID', 'Correlation ID', 'User type', 'Cross tenant access type',
    'Incoming token type', 'Authentication Protocol', 'Unique token identifier',
    'Original transfer method', 'Client credential type', 'Token Protection - Sign In Session',
    'Token Protection - Sign In Session StatusCode', 'App owner tenant ID',
    'Resource ID', 'Resource tenant ID', 'Resource owner tenant ID',
    'Home tenant ID', 'Home tenant name', 'Device ID', 'Compliant', 'Managed',
    'Join Type', 'Through Global Secure Access', 'Global Secure Access IP address',
    'Flagged for review', 'Token issuer type', 'Token issuer name', 'Latency',
    'Managed Identity type', 'Associated Resource Id', 'Federated Token Id',
    'Federated Token Issuer', 'CreatedDateTime'
)

# Global variables
$script:Config = $null
$script:ApiKeys = $null
$script:DetectionRules = $null
$script:IPCache = @{}
$script:ApiCallCount = 0
$script:CurrentApiKeyIndex = 0

#endregion

#region Helper Functions

function Write-Log {
    <#
    .SYNOPSIS
        Writes formatted log messages to console
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        
        [Parameter(Mandatory = $false)]
        [ValidateSet('INFO', 'WARNING', 'ERROR', 'SUCCESS')]
        [string]$Level = 'INFO'
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $color = switch ($Level) {
        'INFO' { 'White' }
        'WARNING' { 'Yellow' }
        'ERROR' { 'Red' }
        'SUCCESS' { 'Green' }
    }
    
    Write-Host "[$timestamp] [$Level] $Message" -ForegroundColor $color
}

function Test-Prerequisites {
    <#
    .SYNOPSIS
        Checks and installs required PowerShell modules
    #>
    
    Write-Log "Checking prerequisites..." -Level INFO
    
    # Check for ImportExcel module
    if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
        Write-Log "ImportExcel module not found. Installing..." -Level WARNING
        try {
            Install-Module -Name ImportExcel -Scope CurrentUser -Force -ErrorAction Stop
            Write-Log "ImportExcel module installed successfully" -Level SUCCESS
        }
        catch {
            Write-Log "Failed to install ImportExcel module: $_" -Level ERROR
            throw "ImportExcel module is required. Please install manually: Install-Module ImportExcel"
        }
    }
    
    # Check for Microsoft.Graph modules if using Graph download
    if ($PSCmdlet.ParameterSetName -eq 'Graph' -or $IncludeAuditLogs) {
        if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
            Write-Log "Microsoft.Graph.Authentication module not found. Installing..." -Level WARNING
            try {
                Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Force -ErrorAction Stop
                Write-Log "Microsoft.Graph.Authentication module installed successfully" -Level SUCCESS
            }
            catch {
                Write-Log "Failed to install Microsoft.Graph.Authentication module: $_" -Level ERROR
                throw "Microsoft.Graph modules are required for Graph API download"
            }
        }
    }
    
    Import-Module ImportExcel -ErrorAction Stop
    Write-Log "Prerequisites check completed" -Level SUCCESS
}

function Initialize-Configuration {
    <#
    .SYNOPSIS
        Loads configuration from file or uses defaults
    #>
    
    Write-Log "Initializing configuration..." -Level INFO
    
    # Load default rules
    try {
        $defaultRules = $script:DefaultRulesJSON | ConvertFrom-Json
        
        # Merge custom rules from config if present
        if ($ConfigFile) {
            try {
                $config = Get-Content -Path $ConfigFile -Raw | ConvertFrom-Json
                
                # Override API keys if present in config
                if ($config.apiKeys.vpnapi) {
                    Write-Log "Loaded API keys from config file" -Level INFO
                }
                
                # Merge custom rules if present
                if ($config.customRules) {
                    $defaultRules.rules += $config.customRules
                    Write-Log "Loaded $($config.customRules.Count) custom detection rules from config" -Level INFO
                }
                
                $script:Config = $config
            }
            catch {
                Write-Log "Failed to load config file: $_" -Level ERROR
                throw
            }
        }
        
        # Validate all rules
        $validatedRules = Test-DetectionRules -Rules $defaultRules
        
        # Store validated rules
        $script:DetectionRules = [PSCustomObject]@{
            rules = $validatedRules
        }
        
        Write-Log "Loaded $($validatedRules.Count) valid detection rules" -Level SUCCESS
    }
    catch {
        Write-Log "Failed to load detection rules: $_" -Level ERROR
        throw
    }
    
    # Initialize API keys from hardcoded values or config
    if ($script:Config -and $script:Config.apiKeys.vpnapi) {
        $script:ApiKeys = $script:Config.apiKeys.vpnapi
    }
    else {
        $script:ApiKeys = $script:HardcodedApiKeys.VPNAPI
    }
    
     
    
    # Validate API keys if IP lookup is enabled
    if (-not $SkipIPLookup -and ($script:ApiKeys.Count -eq 0 -or $null -eq $script:ApiKeys[0] -or $script:ApiKeys[0] -eq '')) {
        Write-Log "No VPN API keys configured. IP intelligence lookups will be skipped." -Level WARNING
        Write-Log "To enable IP lookups, add keys to config file or hardcode in script." -Level WARNING
        $script:SkipIPLookup = $true
    }
    
    Write-Log "Configuration initialized successfully" -Level SUCCESS
}

#endregion

function Test-DetectionRules {
    <#
    .SYNOPSIS
        Validates detection rules for structural integrity and required fields
    #>
    param(
        [Parameter(Mandatory = $true)]
        [object]$Rules
    )
    
    Write-Log "Validating detection rules..." -Level INFO
    
    $validRules = @()
    $ruleIndex = 0
    
    foreach ($rule in $Rules.rules) {
        $ruleIndex++
        $isValid = $true
        $errors = @()
        
        # Required field validation
        if ([string]::IsNullOrWhiteSpace($rule.id)) {
            $errors += "Missing required field: id"
            $isValid = $false
        }
        
        if ([string]::IsNullOrWhiteSpace($rule.name)) {
            $errors += "Missing required field: name"
            $isValid = $false
        }
        
        if ([string]::IsNullOrWhiteSpace($rule.severity)) {
            $errors += "Missing required field: severity"
            $isValid = $false
        }
        elseif ($rule.severity -notmatch '^(Low|Medium|High|Critical)$') {
            $errors += "Invalid severity value: $($rule.severity). Must be Low, Medium, High, or Critical"
            $isValid = $false
        }
        
        if ($null -eq $rule.enabled) {
            $errors += "Missing required field: enabled"
            $isValid = $false
        }
        
        # Validate conditions structure
        if (-not $rule.conditions) {
            $errors += "Missing conditions object"
            $isValid = $false
        }
        else {
            if (-not $rule.conditions.rules -or $rule.conditions.rules.Count -eq 0) {
                $errors += "Conditions must contain at least one rule"
                $isValid = $false
            }
            
            # Validate each condition rule
            foreach ($condition in $rule.conditions.rules) {
                if ([string]::IsNullOrWhiteSpace($condition.field)) {
                    $errors += "Condition missing field property"
                    $isValid = $false
                }
                
                if ([string]::IsNullOrWhiteSpace($condition.operator)) {
                    $errors += "Condition missing operator property"
                    $isValid = $false
                }
                
                # Validate operator
                $validOperators = @('equals', 'notEquals', 'contains', 'notContains', 'startsWith', 
                    'endsWith', 'regex', 'greaterThan', 'lessThan', 'greaterThanOrEqual', 
                    'lessThanOrEqual', 'isNull', 'isNotNull', 'in', 'notIn')
                                   
                if ($condition.operator -and $validOperators -notcontains $condition.operator) {
                    $errors += "Invalid operator: $($condition.operator)"
                    $isValid = $false
                }
            }
        }
        
        # Validate groupBy if group is enabled
        if ($rule.group -eq $true) {
            if (-not $rule.groupBy -or $rule.groupBy.Count -eq 0) {
                $errors += "Rule has group=true but missing or empty groupBy array"
                $isValid = $false
            }
        }
        
        if ($isValid) {
            $validRules += $rule
            Write-Verbose "Rule validated: $($rule.id) - $($rule.name)"
        }
        else {
            Write-Log "Rule #$ruleIndex validation failed: $($rule.id) - $($rule.name)" -Level WARNING
            foreach ($errorMsg in $errors) {
                Write-Log "  - $errorMsg" -Level WARNING
            }
        }
    }
    
    Write-Log "Validated $($validRules.Count) of $ruleIndex rules" -Level SUCCESS
    
    if ($validRules.Count -eq 0) {
        Write-Log "WARNING: No valid detection rules available. Detection engine will not run." -Level WARNING
    }
    
    return $validRules
}


#region CSV Import and Field Normalization

function Import-EntraSignInLogs {
    <#
    .SYNOPSIS
        Imports and normalizes Entra sign-in logs from CSV
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    
    Write-Log "Importing sign-in logs from: $Path" -Level INFO
    
    try {
        # Detect file encoding with BOM detection
        $encoding = 'UTF8'
        try {
            $firstBytes = Get-Content -Path $Path -Encoding Byte -TotalCount 4 -ErrorAction Stop
            
            # UTF-8 BOM
            if ($firstBytes.Count -ge 3 -and $firstBytes[0] -eq 0xEF -and $firstBytes[1] -eq 0xBB -and $firstBytes[2] -eq 0xBF) {
                $encoding = 'UTF8'
            }
            # UTF-16 LE BOM
            elseif ($firstBytes.Count -ge 2 -and $firstBytes[0] -eq 0xFF -and $firstBytes[1] -eq 0xFE) {
                $encoding = 'Unicode'
            }
            # UTF-16 BE BOM
            elseif ($firstBytes.Count -ge 2 -and $firstBytes[0] -eq 0xFE -and $firstBytes[1] -eq 0xFF) {
                $encoding = 'BigEndianUnicode'
            }
            # UTF-32 LE BOM
            elseif ($firstBytes.Count -ge 4 -and $firstBytes[0] -eq 0xFF -and $firstBytes[1] -eq 0xFE -and $firstBytes[2] -eq 0x00 -and $firstBytes[3] -eq 0x00) {
                $encoding = 'UTF32'
            }
            
            Write-Log "Detected file encoding: $encoding" -Level INFO
        }
        catch {
            Write-Log "Could not detect encoding, using UTF8 as default" -Level WARNING
            $encoding = 'UTF8'
        }
        
        # Read CSV as raw text first to handle duplicate columns
        $csvContent = Get-Content -Path $Path -Encoding $encoding -Raw
        
        # Get header line
        $lines = $csvContent -split "`r?`n"
        if ($lines.Count -eq 0) {
            throw "CSV file is empty"
        }
        
        $headers = $lines[0] -split ','
        
        # Check for and handle duplicate headers
        $uniqueHeaders = @{}
        $fixedHeaders = for ($i = 0; $i -lt $headers.Count; $i++) {
            $header = $headers[$i].Trim('"')
            if ($uniqueHeaders.ContainsKey($header)) {
                $uniqueHeaders[$header]++
                "$header`_$($uniqueHeaders[$header])"
            }
            else {
                $uniqueHeaders[$header] = 1
                $header
            }
        }
        
        # Rebuild CSV with fixed headers
        $lines[0] = ($fixedHeaders | ForEach-Object { "`"$_`"" }) -join ','
        $fixedCsvContent = $lines -join "`r`n"
        
        # Create temp file with fixed headers
        $tempFile = [System.IO.Path]::GetTempFileName()
        try {
            $fixedCsvContent | Out-File -FilePath $tempFile -Encoding UTF8 -Force
            
            # Import CSV with fixed headers
            $logs = Import-Csv -Path $tempFile -ErrorAction Stop
            
            if ($logs.Count -eq 0) {
                throw "CSV file is empty or could not be parsed"
            }
            
            Write-Log "Imported $($logs.Count) sign-in events" -Level SUCCESS
            
            # Normalize field names
            $normalizedLogs = $logs | ForEach-Object {
                $normalizedLog = [PSCustomObject]@{}
                $processedFields = @{}
                
                foreach ($property in $_.PSObject.Properties) {
                    $fieldName = $property.Name
                    $fieldValue = $property.Value
                    
                    # Remove suffix added for duplicates (e.g., "Incoming token type_2" -> "Incoming token type")
                    $cleanFieldName = $fieldName -replace '_\d+$', ''
                    
                    # Map to standard field name using normalized fuzzy matching
                    $standardName = Get-MappedFieldName -FieldName $cleanFieldName
                    
                    # Only add if not already processed (handles duplicates by keeping first occurrence)
                    if (-not $processedFields.ContainsKey($standardName)) {
                        # Sanitize field value - convert empty strings to null for consistency
                        $sanitizedValue = $fieldValue
                        if ([string]::IsNullOrWhiteSpace($fieldValue)) {
                            $sanitizedValue = $null
                        }
                        
                        $normalizedLog | Add-Member -MemberType NoteProperty -Name $standardName -Value $sanitizedValue -Force
                        $processedFields[$standardName] = $true
                    }
                }
                
                $normalizedLog
            }
        }
        finally {
            # Clean up temp file
            if (Test-Path $tempFile) {
                Remove-Item $tempFile -Force -ErrorAction SilentlyContinue
            }
        }
        
        Write-Log "Field normalization completed" -Level SUCCESS
        return $normalizedLogs
    }
    catch {
        Write-Log "Failed to import CSV: $_" -Level ERROR
        throw
    }
}

 

#endregion

#region Microsoft Graph API Integration

function Get-EntraSignInLogsFromGraph {
    <#
    .SYNOPSIS
        Downloads sign-in logs via Microsoft Graph API with intelligent chunking and retry logic
    #>
    param(
        [Parameter(Mandatory = $true)]
        [int]$Days
    )
    
    Write-Log "Connecting to Microsoft Graph..." -Level INFO
    Write-Host "`n=================================================" -ForegroundColor Cyan
    Write-Host "  MICROSOFT GRAPH AUTHENTICATION REQUIRED" -ForegroundColor Cyan
    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  You will be prompted to sign in to Microsoft Graph." -ForegroundColor White
    Write-Host "  Required permissions:" -ForegroundColor White
    Write-Host "    - AuditLog.Read.All (read sign-in logs)" -ForegroundColor Gray
    Write-Host "    - Directory.Read.All (read tenant information)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Please complete the authentication in your browser..." -ForegroundColor Yellow
    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host ""
    
    try {
        # Import Microsoft Graph modules
        Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
        
        # Connect to Graph with -NoWelcome to suppress welcome banner
        Connect-MgGraph -Scopes "AuditLog.Read.All", "Directory.Read.All" -NoWelcome -ErrorAction Stop
        
        # Get organization info for tenant details
        $orgInfo = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/organization" -ErrorAction Stop
        $org = $orgInfo.value[0]
        
        # Extract default domain safely
        $defaultDomain = $null
        if ($org.verifiedDomains) {
            foreach ($domain in $org.verifiedDomains) {
                if ($domain.isDefault -eq $true) {
                    $defaultDomain = $domain.name
                    break
                }
            }
            # Fallback to first domain if no default found
            if (-not $defaultDomain -and $org.verifiedDomains.Count -gt 0) {
                $defaultDomain = $org.verifiedDomains[0].name
            }
        }
        
        $script:TenantInfo = [PSCustomObject]@{
            TenantId   = $org.id
            TenantName = $org.displayName
            Domain     = $defaultDomain
        }
        
        Write-Log "Connected to tenant: $($script:TenantInfo.TenantName) ($($script:TenantInfo.Domain))" -Level SUCCESS
        
        # Calculate date filter with adaptive chunking
        $endDate = Get-Date
        $startDate = $endDate.AddDays(-$Days)
        
        Write-Log "Downloading sign-in logs for last $Days days (this may take several minutes)..." -Level INFO
        
        # Adaptive chunking strategy
        if ($Days -le 7) {
            $chunkSizeDays = $Days
            Write-Verbose "Using single query for $Days-day range (optimal for small ranges)"
        }
        elseif ($Days -le 14) {
            $chunkSizeDays = 7
            Write-Verbose "Using 7-day chunks for $Days-day range"
        }
        else {
            $chunkSizeDays = 3
            Write-Verbose "Using 3-day chunks for $Days-day range (optimal for reliability)"
        }
        
        $dateChunks = @()
        $currentStart = $startDate
        while ($currentStart -lt $endDate) {
            $currentEnd = $currentStart.AddDays($chunkSizeDays)
            if ($currentEnd -gt $endDate) {
                $currentEnd = $endDate
            }
            
            $dateChunks += [PSCustomObject]@{
                Start = $currentStart
                End   = $currentEnd
            }
            
            $currentStart = $currentEnd
        }
        
        Write-Log "Breaking $Days-day query into $($dateChunks.Count) chunks ($chunkSizeDays-day windows)..." -Level INFO
        Write-Log "Graph API is retrieving logs in batches. Please wait..." -Level INFO
        
        # Download sign-ins with pagination and retry logic
        $allSignIns = [System.Collections.ArrayList]@()
        $totalBatchCount = 0
        $chunkNumber = 0
        
        foreach ($chunk in $dateChunks) {
            $chunkNumber++
            $chunkStartStr = $chunk.Start.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            $chunkEndStr = $chunk.End.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            
            Write-Log "Processing chunk $chunkNumber of $($dateChunks.Count): $($chunk.Start.ToString('yyyy-MM-dd')) to $($chunk.End.ToString('yyyy-MM-dd'))" -Level INFO
            
            $uri = "https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter=createdDateTime ge $chunkStartStr and createdDateTime lt $chunkEndStr"
            $batchCount = 0
            $maxRetries = 3
            $retryDelaySeconds = 5
            $maxBatchesPerChunk = 50  # CRITICAL: Prevent infinite loops
        
            do {
                $retryCount = 0
                $batchSuccess = $false
                
                # CRITICAL: Circuit breaker for infinite loops
                if ($batchCount -ge $maxBatchesPerChunk) {
                    Write-Log "ERROR: Exceeded maximum batches ($maxBatchesPerChunk) for chunk $chunkNumber. Moving to next chunk." -Level ERROR
                    Write-Log "This may indicate an API issue or infinite pagination loop." -Level ERROR
                    break
                }
            
                while (-not $batchSuccess -and $retryCount -lt $maxRetries) {
                    try {
                        $batchCount++
                    
                        $response = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
                    
                        # CRITICAL: Validate response structure
                        if (-not $response) {
                            Write-Log "WARNING: Batch #$batchCount returned null response" -Level WARNING
                            break
                        }
                    
                        # DIAGNOSTIC: Log response structure
                        Write-Verbose "Response type: $($response.GetType().Name)"
                        $hasValueProperty = $null -ne $response.PSObject.Properties['value']
                        Write-Verbose "Response has .value property: $hasValueProperty"
                        if ($hasValueProperty) {
                            $valueType = if ($response.value) { $response.value.GetType().Name } else { 'null' }
                            $valueCount = if ($response.value -is [Array]) { $response.value.Count } else { 'N/A' }
                            Write-Verbose "Response.value type: $valueType, Count: $valueCount"
                        }
                        
                        # CRITICAL FIX: Distinguish between missing .value property and empty array
                        if ($null -eq $response.value) {
                            Write-Verbose "Batch #$batchCount - response.value is null, checking if response itself is array"
                        
                            # Sometimes response itself might be the array
                            if ($response -is [System.Array]) {
                                $responseValue = $response
                            }
                            else {
                                Write-Log "WARNING: Batch #$batchCount returned invalid response structure (null value, not array)" -Level WARNING
                                break
                            }
                        }
                        elseif ($response.value -is [System.Array] -and $response.value.Count -eq 0) {
                            # VALID: Empty array means no data for this date range - this is OK, move on
                            Write-Verbose "Batch #$batchCount - Empty result set (0 records) - chunk has no data"
                            $responseValue = @()
                            # Set uri to null to exit loop for this chunk
                            $uri = $null
                            break
                        }
                        else {
                            $responseValue = $response.value
                        }
                    
                        # Filter out non-object data
                        $validRecords = @()
                        foreach ($item in $responseValue) {
                            if ($null -eq $item) { 
                                Write-Verbose "Skipping null item"
                                continue 
                            }
                        
                            if ($item -is [string]) { 
                                Write-Verbose "Skipping string data: $($item.Substring(0, [Math]::Min(50, $item.Length)))..."
                                continue 
                            }
                        
                            if ($item -is [System.Management.Automation.PSCustomObject] -or $item -is [hashtable]) {
                                $hasValidProperty = $false
                                
                                $propertyNames = @()
                                if ($item -is [hashtable]) {
                                    $propertyNames = $item.Keys
                                }
                                else {
                                    $propertyNames = $item.PSObject.Properties.Name
                                }
                                
                                # Expanded validation list
                                $signInIndicators = @('createddatetime', 'userprincipalname', 'userid', 'id', 'ipaddress', 
                                    'appdisplayname', 'appid', 'status', 'location', 'correlationid', 'devicedetail', 
                                    'clientappused', 'conditionalaccessstatus', 'resourcedisplayname')
                                
                                foreach ($prop in $propertyNames) {
                                    $propLower = $prop.ToLower()
                                    if ($signInIndicators -contains $propLower) {
                                        $hasValidProperty = $true
                                        Write-Verbose "Found valid sign-in property: $prop"
                                        break
                                    }
                                }
                                
                                if ($hasValidProperty) {
                                    $validRecords += $item
                                    Write-Verbose "Added valid sign-in record (#$($validRecords.Count))"
                                }
                                else {
                                    Write-Verbose "Skipping object without sign-in properties"
                                }
                            }
                            else {
                                Write-Verbose "Skipping non-object item of type: $($item.GetType().Name)"
                            }
                        }
                    
                        if ($validRecords.Count -gt 0) {
                            $allSignIns.AddRange($validRecords)
                        }
                    
                        $uri = $response.'@odata.nextLink'
                    
                        # Progress indicators
                        $progressPercent = [int](($chunkNumber / $dateChunks.Count) * 100)
                        $statusMsg = "Chunk $chunkNumber/$($dateChunks.Count): $($allSignIns.Count) events (Batch #$batchCount"
                        if ($uri) {
                            $statusMsg += ", more data..."
                        }
                        else {
                            $statusMsg += ", complete"
                        }
                        $statusMsg += ")"
                        Write-Progress -Activity "Downloading Sign-In Logs from Microsoft Graph" `
                            -Status $statusMsg `
                            -PercentComplete $progressPercent
                        Write-Verbose "Batch #$batchCount - Retrieved $($validRecords.Count) valid events | Total: $($allSignIns.Count) | NextLink: $($null -ne $uri)"
                    
                        $batchSuccess = $true
                    }
                    catch {
                        $errorMessage = $_.Exception.Message
                        $errorDetails = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { '' }
                        $httpStatus = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 'N/A' }
                        
                        Write-Verbose "API Error Details: Status=$httpStatus, Message=$errorMessage"
                    
                        # Handle timeouts
                        if ($errorMessage -match "task was canceled|timeout|timed out|408|504") {
                            $retryCount++
                            if ($retryCount -lt $maxRetries) {
                                Write-Log "Timeout on batch #$batchCount (attempt $retryCount/$maxRetries). Retrying in $retryDelaySeconds seconds..." -Level WARNING
                                Start-Sleep -Seconds $retryDelaySeconds
                                $retryDelaySeconds = $retryDelaySeconds * 2
                            }
                            else {
                                Write-Log "Max retries reached for batch #$batchCount. Moving to next chunk." -Level ERROR
                                Write-Log "Error: $errorMessage" -Level ERROR
                                break
                            }
                        }
                        elseif ($errorMessage -match "429|Too Many Requests|throttle") {
                            Write-Log "Rate limited on batch #$batchCount. Waiting 60 seconds before retry..." -Level WARNING
                            Start-Sleep -Seconds 60
                            $retryCount++
                            if ($retryCount -ge $maxRetries) {
                                Write-Log "Max retries reached after rate limiting. Moving to next chunk." -Level ERROR
                                break
                            }
                        }
                        else {
                            Write-Log "Error during Graph API call (batch #$batchCount): $errorMessage" -Level ERROR
                            if ($errorDetails) {
                                Write-Log "Error details: $errorDetails" -Level ERROR
                            }
                            break
                        }
                    }
                }
            
                if (-not $batchSuccess -and -not $uri) {
                    Write-Log "Failed to retrieve batch for this chunk. Moving to next chunk." -Level WARNING
                    break
                }
            
            } while ($uri)
        
            $totalBatchCount += $batchCount
            Write-Log "Chunk $chunkNumber complete: Retrieved $($allSignIns.Count) total events so far" -Level INFO
        }
        
        Write-Progress -Activity "Downloading Sign-Ins" -Completed
        
        Write-Log "Downloaded $($allSignIns.Count) sign-in events across $($dateChunks.Count) time chunks ($totalBatchCount total batches)" -Level SUCCESS
        
        # Handle empty results
        if (-not $allSignIns -or $allSignIns.Count -eq 0) {
            Write-Log "No sign-in logs found for the specified time period ($Days days)" -Level WARNING
            Write-Log "This may be due to API timeout, insufficient permissions, or no activity in the date range" -Level WARNING
            return @()
        }
        
        # Convert Graph API response to CSV-like format
        $convertedLogs = $allSignIns | ForEach-Object {
            [PSCustomObject]@{
                CreatedDateTime                     = $_.createdDateTime
                UserPrincipalName                   = $_.userPrincipalName
                UserDisplayName                     = $_.userDisplayName
                UserId                              = $_.userId
                IPAddress                           = $_.ipAddress
                Location                            = if ($_.location) {
                    $city = if ($_.location.city) { $_.location.city } else { '' }
                    $state = if ($_.location.state) { $_.location.state } else { '' }
                    $country = if ($_.location.countryOrRegion) { $_.location.countryOrRegion } else { '' }
                    
                    $parts = @()
                    if (-not [string]::IsNullOrWhiteSpace($city)) { $parts += $city }
                    if (-not [string]::IsNullOrWhiteSpace($state)) { $parts += $state }
                    if (-not [string]::IsNullOrWhiteSpace($country)) { $parts += $country }
                    
                    if ($parts.Count -gt 0) {
                        $parts -join ', '
                    }
                    else {
                        $null
                    }
                }
                else {
                    $null
                }
                Status                              = if ($_.status.errorCode -eq 0) { 'Success' } else { 'Failure' }
                'Sign-in error code'                = $_.status.errorCode
                'Failure reason'                    = $_.status.failureReason
                AppDisplayName                      = $_.appDisplayName
                'Application ID'                    = $_.appId
                Resource                            = $_.resourceDisplayName
                'Resource ID'                       = $_.resourceId
                ClientAppUsed                       = $_.clientAppUsed
                DeviceOS                            = $_.deviceDetail.operatingSystem
                Browser                             = $_.deviceDetail.browser
                UserAgent                           = $_.userAgent
                'Multifactor authentication result' = $_.mfaDetail.authMethod
                'Authentication requirement'        = $_.authenticationRequirement
                'Conditional Access'                = $_.conditionalAccessStatus
                'Session ID'                        = $_.sessionId
                'Autonomous system number'          = $_.autonomousSystemNumber
            }
        }
        
        return $convertedLogs
    }
    catch {
        $errorMsg = $_.Exception.Message
        Write-Log "Failed to download sign-in logs from Graph: $errorMsg" -Level ERROR
        
        if ($errorMsg -match "Insufficient privileges|Authorization_RequestDenied|Forbidden") {
            Write-Log "PERMISSION ERROR: Your account lacks required permissions" -Level ERROR
            Write-Log "Required: AuditLog.Read.All + Global Reader/Security Reader/Reports Reader role" -Level ERROR
        }
        elseif ($errorMsg -match "Premium|license|tier") {
            Write-Log "LICENSE ERROR: Sign-in logs require Entra ID P1 or P2 license" -Level ERROR
        }
        elseif ($errorMsg -match "timeout|timed out|task was canceled") {
            Write-Log "TIMEOUT ERROR: Graph API request exceeded time limit" -Level ERROR
            Write-Log "Try: 1) Smaller date range, 2) Export from portal and use -CsvPath" -Level WARNING
        }
        
        throw
    }
}

function Get-EntraAuditLogsFromGraph {
    <#
    .SYNOPSIS
        Downloads audit logs for all users via Microsoft Graph API
    #>
    param(
        [Parameter(Mandatory = $true)]
        [int]$Days
    )
    
    Write-Log "Downloading audit logs for last $Days days..." -Level INFO
    
    try {
        # Calculate date filter
        $startDate = (Get-Date).AddDays(-$Days).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        
        # Download directory audits with pagination
        $allAudits = @()
        $uri = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=activityDateTime ge $startDate"
        
        do {
            try {
                $response = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
                $allAudits += $response.value
                $uri = $response.'@odata.nextLink'
                
                Write-Progress -Activity "Downloading Audit Logs" -Status "$($allAudits.Count) events retrieved..." -PercentComplete -1
            }
            catch {
                Write-Log "Error during audit log download: $_" -Level ERROR
                break
            }
        } while ($uri)
        
        Write-Progress -Activity "Downloading Audit Logs" -Completed
        
        Write-Log "Downloaded $($allAudits.Count) audit events" -Level SUCCESS
        
        # Sort by date/time - newest first
        $allAudits = $allAudits | Sort-Object { 
            try {
                if ($_.activityDateTime) {
                    [DateTime]::Parse($_.activityDateTime)
                }
                else {
                    [DateTime]::MinValue
                }
            }
            catch {
                [DateTime]::MinValue
            }
        } -Descending
        
        # Convert to flat structure with complete field set
        # Note: ActivityDateTime from Graph API is in UTC
        $convertedAudits = $allAudits | ForEach-Object {
            [PSCustomObject]@{
                'ActivityDateTime (UTC)' = $_.activityDateTime
                'ActivityDisplayName'    = $_.activityDisplayName
                'Category'               = $_.category
                'Result'                 = $_.result
                'ResultReason'           = $_.resultReason
                'InitiatedByUser'        = $_.initiatedBy.user.userPrincipalName
                'InitiatedByUserID'      = $_.initiatedBy.user.id
                'InitiatedByApp'         = $_.initiatedBy.app.displayName
                'InitiatedByAppID'       = $_.initiatedBy.app.appId
                'TargetResources'        = ($_.targetResources | ForEach-Object { "$($_.displayName) ($($_.type))" }) -join "; "
                'TargetResourcesDetails' = ($_.targetResources | ConvertTo-Json -Compress)
                'IPAddress'              = $_.initiatedBy.user.ipAddress
                'UserAgent'              = $_.initiatedBy.user.userAgent
                'Location'               = if ($_.initiatedBy.user.location) { 
                    "$($_.initiatedBy.user.location.city), $($_.initiatedBy.user.location.state), $($_.initiatedBy.user.location.countryOrRegion)" 
                }
                else { '' }
                'LoggedByService'        = $_.loggedByService
                'OperationType'          = $_.operationType
                'CorrelationId'          = $_.correlationId
                'Id'                     = $_.id
            }
        }
        
        return $convertedAudits
    }
    catch {
        Write-Log "Failed to download audit logs: $_" -Level ERROR
        throw
    }
}

#endregion

#region IP Intelligence and Enrichment

function Get-IPIntelligence {
    <#
    .SYNOPSIS
        Queries VPN API for IP intelligence data
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$IPAddress
    )
    
    # Check cache first
    if ($script:IPCache.ContainsKey($IPAddress)) {
        return $script:IPCache[$IPAddress]
    }
    
    # Validate IP address
    if ($IPAddress -match '^\s*$' -or $IPAddress -eq '-' -or $IPAddress -eq 'N/A') {
        return $null
    }
    
    # Check if we have API keys
    if ($script:ApiKeys.Count -eq 0 -or $null -eq $script:ApiKeys[0] -or $script:ApiKeys[0] -eq '') {
        return $null
    }
    
    try {
        # Get current API key
        $currentKey = $script:ApiKeys[$script:CurrentApiKeyIndex]
        $uri = "https://vpnapi.io/api/$IPAddress?key=$currentKey"
        
        # Make API call
        $response = Invoke-RestMethod -Uri $uri -Method GET -ErrorAction Stop -TimeoutSec 10
        
        $script:ApiCallCount++
        
        # Create result object
        $result = [PSCustomObject]@{
            IsVPN   = $response.security.vpn
            IsProxy = $response.security.proxy
            IsTor   = $response.security.tor
            IsRelay = $response.security.relay
            Country = $response.location.country
            City    = $response.location.city
            ISP     = $response.network.autonomous_system_organization
            ASN     = $response.network.autonomous_system_number
            Cached  = $false
        }
        
        # Cache result
        $script:IPCache[$IPAddress] = $result
        
        return $result
    }
    catch {
        $errorMessage = $_.Exception.Message
        
        # Check for rate limit
        if ($errorMessage -match 'maximum|daily|limit|429') {
            Write-Log "API key rate limit reached. Rotating to next key..." -Level WARNING
            
            # Rotate to next key
            $script:CurrentApiKeyIndex++
            if ($script:CurrentApiKeyIndex -ge $script:ApiKeys.Count) {
                Write-Log "All API keys exhausted. Skipping remaining IP lookups." -Level WARNING
                return $null
            }
            
            # Retry with next key
            return Get-IPIntelligence -IPAddress $IPAddress
        }
        
        Write-Log "IP lookup failed for $IPAddress : $errorMessage" -Level WARNING
        return $null
    }
}

function Add-IPIntelligenceToLogs {
    <#
    .SYNOPSIS
        Enriches log entries with IP intelligence data
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Logs
    )
    
    # Handle empty logs
    if (-not $Logs -or $Logs.Count -eq 0) {
        Write-Log "No logs provided for IP enrichment" -Level WARNING
        return @()
    }
    
    if ($SkipIPLookup) {
        Write-Log "Skipping IP intelligence lookups (disabled)" -Level INFO
        return $Logs
    }
    
    Write-Log "Starting IP intelligence enrichment..." -Level INFO
    
    # Get unique IPs
    $uniqueIPs = $Logs | Select-Object -ExpandProperty IPAddress -Unique | Where-Object { $_ -and $_ -notmatch '^\s*$' }
    Write-Log "Processing $($uniqueIPs.Count) unique IP addresses..." -Level INFO
    
    $progress = 0
    foreach ($ip in $uniqueIPs) {
        $progress++
        Write-Progress -Activity "IP Intelligence Lookup" -Status "Processing $ip ($progress of $($uniqueIPs.Count))" -PercentComplete (($progress / $uniqueIPs.Count) * 100)
        
        $ipInfo = Get-IPIntelligence -IPAddress $ip
        
        # Small delay to avoid overwhelming API
        Start-Sleep -Milliseconds 100
    }
    
    Write-Progress -Activity "IP Intelligence Lookup" -Completed
    
    # Add enrichment data to logs
    $enrichedLogs = $Logs | ForEach-Object {
        $log = $_
        $ipInfo = $script:IPCache[$log.IPAddress]
        
        if ($ipInfo) {
            $log | Add-Member -MemberType NoteProperty -Name 'VPN_Detected' -Value $ipInfo.IsVPN -Force
            $log | Add-Member -MemberType NoteProperty -Name 'Proxy_Detected' -Value $ipInfo.IsProxy -Force
            $log | Add-Member -MemberType NoteProperty -Name 'Tor_Detected' -Value $ipInfo.IsTor -Force
            $log | Add-Member -MemberType NoteProperty -Name 'Relay_Detected' -Value $ipInfo.IsRelay -Force
            $log | Add-Member -MemberType NoteProperty -Name 'IP_Country' -Value $ipInfo.Country -Force
            $log | Add-Member -MemberType NoteProperty -Name 'IP_ISP' -Value $ipInfo.ISP -Force
        }
        
        $log
    }
    
    Write-Log "IP intelligence enrichment completed ($($script:ApiCallCount) API calls made)" -Level SUCCESS
    
    return $enrichedLogs
}

#endregion

#region Detection Engine


function Test-RuleConditions {
    <#
    .SYNOPSIS
        Evaluates rule conditions against log entries
    #>
    param(
        [Parameter(Mandatory = $true)]
        [array]$Logs,
        
        [Parameter(Mandatory = $true)]
        [object]$Rule
    )
    
    $matchedLogs = @()
    
    try {
        # Simple field-based conditions
        if ($Rule.conditions) {
            foreach ($log in $Logs) {
                try {
                    $isMatch = Test-ConditionGroup -Log $log -ConditionGroup $Rule.conditions
                    
                    if ($isMatch) {
                        $matchedLogs += $log
                    }
                }
                catch {
                    Write-Log "Error evaluating rule '$($Rule.name)' for user $($log.UserPrincipalName): $_" -Level WARNING
                    continue
                }
            }
        }
    }
    catch {
        Write-Log "Error in Test-RuleConditions for rule '$($Rule.name)': $_" -Level ERROR
    }
    
    return $matchedLogs
}

function Test-ConditionGroup {
    <#
    .SYNOPSIS
        Evaluates a group of conditions with AND/OR logic
    #>
    param(
        [Parameter(Mandatory = $true)]
        [object]$Log,
        
        [Parameter(Mandatory = $true)]
        [object]$ConditionGroup
    )
    
    # Validate inputs
    if (-not $Log) {
        Write-Log "Null log entry passed to Test-ConditionGroup" -Level WARNING
        return $false
    }
    
    if (-not $ConditionGroup) {
        Write-Log "Null condition group passed to Test-ConditionGroup" -Level WARNING
        return $false
    }
    
    $operator = if ($ConditionGroup.operator) { $ConditionGroup.operator.ToUpper() } else { 'AND' }
    $conditions = $ConditionGroup.rules
    
    if (-not $conditions -or $conditions.Count -eq 0) {
        return $false
    }
    
    $results = @()
    
    foreach ($condition in $conditions) {
        $result = Test-SingleCondition -Log $Log -Condition $condition
        $results += $result
    }
    
    # Apply operator logic
    if ($operator -eq 'AND') {
        # All conditions must be true
        return ($results -notcontains $false)
    }
    elseif ($operator -eq 'OR') {
        # At least one condition must be true
        return ($results -contains $true)
    }
    
    return $false
}

function Test-SingleCondition {
    <#
    .SYNOPSIS
        Evaluates a single condition against a log entry with robust field checking
    #>
    param(
        [Parameter(Mandatory = $true)]
        [object]$Log,
        
        [Parameter(Mandatory = $true)]
        [object]$Condition
    )
    
    # Validate condition structure
    if (-not $Condition.field -or -not $Condition.operator) {
        Write-Log "Invalid condition structure: missing field or operator" -Level WARNING
        return $false
    }
    
    $fieldName = $Condition.field
    $operator = $Condition.operator
    $expectedValue = $Condition.value
    
    # Get field value from log with comprehensive error handling
    $actualValue = $null
    try {
        # Check if property exists using multiple methods for compatibility
        $propertyExists = $false
        
        if ($Log.PSObject.Properties.Name -contains $fieldName) {
            $propertyExists = $true
        }
        elseif ($Log.PSObject.Properties[$fieldName]) {
            $propertyExists = $true
        }
        
        if ($propertyExists) {
            $actualValue = $Log.$fieldName
        }
        else {
            # Field doesn't exist in log - return false for most operators
            # This allows rules to gracefully handle missing fields
            if ($operator -eq 'isNull') {
                return $true
            }
            return $false
        }
    }
    catch {
        Write-Log "Error accessing field '$fieldName': $_" -Level WARNING
        # Treat access errors as missing fields
        if ($operator -eq 'isNull') {
            return $true
        }
        return $false
    }
    
    # Special handling for Location field - validate it has meaningful data
    if ($fieldName -eq 'Location' -and -not (Test-ValidLocation -Location $actualValue)) {
        # Location is empty or invalid (e.g., ", ," or ", , DE")
        # Treat as null for comparison purposes
        $actualValue = $null
    }
    
    # Evaluate based on operator
    switch ($operator) {
        'equals' {
            if ($null -eq $actualValue -and $null -eq $expectedValue) { return $true }
            if ($null -eq $actualValue -or $null -eq $expectedValue) { return $false }
            return $actualValue -eq $expectedValue
        }
        'notEquals' {
            if ($null -eq $actualValue -and $null -eq $expectedValue) { return $false }
            if ($null -eq $actualValue -or $null -eq $expectedValue) { return $true }
            return $actualValue -ne $expectedValue
        }
        'contains' {
            if ($null -eq $actualValue -or [string]::IsNullOrWhiteSpace($actualValue)) { return $false }
            if ($null -eq $expectedValue) { return $false }
            return $actualValue -like "*$expectedValue*"
        }
        'notContains' {
            # Empty/whitespace values should not match "not contains"
            if ($null -eq $actualValue -or [string]::IsNullOrWhiteSpace($actualValue)) { return $false }
            if ($null -eq $expectedValue) { return $true }
            return $actualValue -notlike "*$expectedValue*"
        }
        'startsWith' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -like "$expectedValue*"
        }
        'endsWith' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -like "*$expectedValue"
        }
        'regex' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -match $expectedValue
        }
        'greaterThan' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -gt $expectedValue
        }
        'lessThan' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -lt $expectedValue
        }
        'greaterThanOrEqual' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -ge $expectedValue
        }
        'lessThanOrEqual' {
            if ($null -eq $actualValue) { return $false }
            return $actualValue -le $expectedValue
        }
        'isNull' {
            return [string]::IsNullOrWhiteSpace($actualValue)
        }
        'isNotNull' {
            return -not [string]::IsNullOrWhiteSpace($actualValue)
        }
        'in' {
            if ($null -eq $actualValue) { return $false }
            # expectedValue should be an array
            return $expectedValue -contains $actualValue
        }
        'notIn' {
            if ($null -eq $actualValue) { return $true }
            return $expectedValue -notcontains $actualValue
        }
        default {
            Write-Log "Unknown operator: $operator" -Level WARNING
            return $false
        }
    }
}

function Invoke-ThreatDetection {
    <#
    .SYNOPSIS
        Runs detection rules against sign-in logs
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$SignInLogs
    )
    
    Write-Log "Running threat detection rules..." -Level INFO
    
    # Handle empty logs
    if (-not $SignInLogs -or $SignInLogs.Count -eq 0) {
        Write-Log "No logs provided for threat detection" -Level WARNING
        return @()
    }
    
    # Initialize detections array - ensure it's never null
    $detections = [System.Collections.ArrayList]@()
    
    # Evaluate each enabled rule
    foreach ($rule in $script:DetectionRules.rules) {
        if (-not $rule.enabled) {
            continue
        }
        
        Write-Log "Evaluating rule: $($rule.name)" -Level INFO
        
        # Evaluate rule against all logs
        $matchedLogs = Test-RuleConditions -Logs $SignInLogs -Rule $rule
        
        if ($matchedLogs.Count -gt 0) {
            Write-Host "`n" -NoNewline
            Write-Log "DETECTION ALERT: Rule '$($rule.name)' matched $($matchedLogs.Count) events" -Level WARNING
            Write-Log "Severity: $($rule.severity) | Description: $($rule.description)" -Level WARNING
            
            # Log first few matches for debugging (verbose only)
            $sampleCount = [Math]::Min(3, $matchedLogs.Count)
            Write-Verbose "Sample matches:"
            for ($i = 0; $i -lt $sampleCount; $i++) {
                $sample = $matchedLogs[$i]
                Write-Verbose "  [$($i + 1)] User: $($sample.UserPrincipalName) | Location: $($sample.Location) | Status: $($sample.Status)"
            }
            Write-Host "`n" -NoNewline
            
            foreach ($matchedLog in $matchedLogs) {
                $detections.Add([PSCustomObject]@{
                        RuleId      = $rule.id
                        RuleName    = $rule.name
                        Severity    = $rule.severity
                        Description = $rule.description
                        LogEntry    = $matchedLog
                        Timestamp   = $matchedLog.CreatedDateTime
                        User        = $matchedLog.UserPrincipalName
                        IPAddress   = $matchedLog.IPAddress
                    }) | Out-Null
            }
        }
    }
    
    Write-Log "Detection completed. Found $($detections.Count) suspicious activities" -Level SUCCESS
    
    # Return as array to ensure consistent type
    return @($detections)
}

function Add-DetectionFlags {
    <#
    .SYNOPSIS
        Adds detection flag columns to logs with advanced grouping support
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Logs,
        
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Detections
    )
    
    # Handle empty logs
    if (-not $Logs -or $Logs.Count -eq 0) {
        Write-Log "No logs provided for detection flags" -Level WARNING
        return @()
    }
    
    # Create detection lookup hashtable for faster matching
    $detectionLookup = @{}
    $incidentCounters = @{}
    
    foreach ($detection in $Detections) {
        try {
            # Create unique key from log entry fields (handle nulls safely)
            $timestamp = if ($detection.Timestamp) { $detection.Timestamp } else { '' }
            $user = if ($detection.User) { $detection.User } else { '' }
            $ip = if ($detection.IPAddress) { $detection.IPAddress } else { '' }
            
            $key = "$timestamp|$user|$ip"
            
            # Get the rule configuration to check grouping settings
            $ruleId = $detection.RuleId
            $rule = $script:DetectionRules.rules | Where-Object { $_.id -eq $ruleId } | Select-Object -First 1
            
            # Determine if grouping is enabled for this rule
            $shouldGroup = $false
            $groupByFields = @()
            
            if ($rule -and $rule.group -eq $true -and $rule.groupBy) {
                $shouldGroup = $true
                $groupByFields = $rule.groupBy
            }
            
            # Calculate incident number based on grouping configuration
            if ($shouldGroup -and $groupByFields.Count -gt 0) {
                # Build grouping key from specified fields
                $groupKeyParts = @()
                foreach ($field in $groupByFields) {
                    $fieldValue = ''
                    if ($detection.LogEntry.PSObject.Properties.Name -contains $field) {
                        $fieldValue = if ($detection.LogEntry.$field) { $detection.LogEntry.$field } else { '' }
                    }
                    $groupKeyParts += $fieldValue
                }
                $groupKey = "$ruleId|$($groupKeyParts -join '|')"
                
                # CRITICAL FIX: Check if this exact group already exists
                # If it exists, reuse the incident number. If not, create new one.
                if (-not $incidentCounters.ContainsKey($groupKey)) {
                    # This is a NEW group - assign next incident number
                    $simpleRuleKey = $ruleId
                    if (-not $incidentCounters.ContainsKey($simpleRuleKey)) {
                        $incidentCounters[$simpleRuleKey] = 1
                    }
                    
                    # Assign and increment the rule's counter
                    $incidentNumber = $incidentCounters[$simpleRuleKey]
                    $incidentCounters[$simpleRuleKey]++
                    
                    # Store the incident number for this group
                    $incidentCounters[$groupKey] = $incidentNumber
                }
                else {
                    # This group already exists - reuse its incident number
                    $incidentNumber = $incidentCounters[$groupKey]
                }
            }
            else {
                # No grouping - each detection gets a unique sequential number
                $simpleKey = $ruleId
                if (-not $incidentCounters.ContainsKey($simpleKey)) {
                    $incidentCounters[$simpleKey] = 1
                }
                
                $incidentNumber = $incidentCounters[$simpleKey]
                $incidentCounters[$simpleKey]++
            }
            
            # Add incident number and grouping info to detection
            $detection | Add-Member -MemberType NoteProperty -Name 'IncidentNumber' -Value $incidentNumber -Force
            $detection | Add-Member -MemberType NoteProperty -Name 'IsGrouped' -Value $shouldGroup -Force
            
            # Add to lookup (support multiple detections per log)
            if (-not $detectionLookup.ContainsKey($key)) {
                $detectionLookup[$key] = @()
            }
            $detectionLookup[$key] += $detection
        }
        catch {
            Write-Log "Warning: Could not process detection for lookup: $_" -Level WARNING
            continue
        }
    }
    
    # Add flag columns to each log entry
    $flaggedLogs = $Logs | ForEach-Object {
        $log = $_
        
        try {
            # Create matching key (handle nulls safely)
            $timestamp = if ($log.CreatedDateTime) { $log.CreatedDateTime } else { '' }
            $user = if ($log.UserPrincipalName) { $log.UserPrincipalName } else { '' }
            $ip = if ($log.IPAddress) { $log.IPAddress } else { '' }
            
            $key = "$timestamp|$user|$ip"
            
            # Look up detections for this log
            $logDetections = $detectionLookup[$key]
            
            if ($logDetections -and $logDetections.Count -gt 0) {
                # CRITICAL FIX: Each log should only have ONE detection with ONE incident number
                # If multiple detections exist, take the first one only
                $primaryDetection = $logDetections[0]
                
                $flagNames = "$($primaryDetection.RuleName) [$($primaryDetection.IncidentNumber)]"
                
                # Use only the primary detection for severity and description
                $flagSeverities = $primaryDetection.Severity
                $flagDescriptions = "[$($primaryDetection.RuleId)-$($primaryDetection.IncidentNumber)] $($primaryDetection.RuleName): $($primaryDetection.Description)"
                
                $log | Add-Member -MemberType NoteProperty -Name 'Detection_Flag' -Value $flagNames -Force
                $log | Add-Member -MemberType NoteProperty -Name 'Detection_Severity' -Value $flagSeverities -Force
                $log | Add-Member -MemberType NoteProperty -Name 'Detection_Description' -Value $flagDescriptions -Force
            }
            else {
                # No detections for this log
                $log | Add-Member -MemberType NoteProperty -Name 'Detection_Flag' -Value '' -Force
                $log | Add-Member -MemberType NoteProperty -Name 'Detection_Severity' -Value '' -Force
                $log | Add-Member -MemberType NoteProperty -Name 'Detection_Description' -Value '' -Force
            }
        }
        catch {
            Write-Log "Warning: Could not add detection flags to log entry: $_" -Level WARNING
            # Add empty flags on error
            $log | Add-Member -MemberType NoteProperty -Name 'Detection_Flag' -Value '' -Force
            $log | Add-Member -MemberType NoteProperty -Name 'Detection_Severity' -Value '' -Force
            $log | Add-Member -MemberType NoteProperty -Name 'Detection_Description' -Value '' -Force
        }
        
        $log
    }
    
    return $flaggedLogs
}

#endregion

#region Statistics and Analysis

function Get-LogStatistics {
    <#
    .SYNOPSIS
        Calculates statistics from sign-in logs
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Logs
    )
    
    Write-Log "Calculating log statistics..." -Level INFO
    
    # Handle empty logs
    if (-not $Logs -or $Logs.Count -eq 0) {
        Write-Log "No logs provided for statistics calculation" -Level WARNING
        return [PSCustomObject]@{
            TotalEvents        = 0
            UniqueUsers        = 0
            UniqueIPs          = 0
            UniqueApplications = 0
            SuccessfulSignIns  = 0
            FailedSignIns      = 0
            DateRange          = @{ Start = $null; End = $null }
            TopUsers           = @()
            TopApplications    = @()
            TopLocations       = @()
        }
    }
    
    try {
        # Helper function to safely extract property with fallback
        $safeExtract = {
            param($objects, $propertyName)
            $results = @()
            foreach ($obj in $objects) {
                try {
                    if ($obj.PSObject.Properties.Name -contains $propertyName) {
                        $val = $obj.$propertyName
                        if (-not [string]::IsNullOrWhiteSpace($val)) {
                            $results += $val
                        }
                    }
                }
                catch { }
            }
            return $results
        }
        
        # Extract field values safely
        $userNames = & $safeExtract $Logs 'UserPrincipalName'
        $ipAddresses = & $safeExtract $Logs 'IPAddress'
        $appNames = & $safeExtract $Logs 'AppDisplayName'
        $timestamps = & $safeExtract $Logs 'CreatedDateTime'
        
        $stats = [PSCustomObject]@{
            TotalEvents        = $Logs.Count
            UniqueUsers        = ($userNames | Select-Object -Unique | Measure-Object).Count
            UniqueIPs          = ($ipAddresses | Select-Object -Unique | Measure-Object).Count
            UniqueApplications = ($appNames | Select-Object -Unique | Measure-Object).Count
            SuccessfulSignIns  = ($Logs | Where-Object { 
                    try { $_.PSObject.Properties.Name -contains 'Status' -and $_.Status -eq 'Success' } 
                    catch { $false } 
                } | Measure-Object).Count
            FailedSignIns      = ($Logs | Where-Object { 
                    try { $_.PSObject.Properties.Name -contains 'Status' -and $_.Status -ne 'Success' } 
                    catch { $false } 
                } | Measure-Object).Count
            DateRange          = @{
                Start = if ($timestamps.Count -gt 0) { ($timestamps | Measure-Object -Minimum).Minimum } else { $null }
                End   = if ($timestamps.Count -gt 0) { ($timestamps | Measure-Object -Maximum).Maximum } else { $null }
            }
            TopUsers           = if ($userNames.Count -gt 0) { 
                $Logs | Where-Object { $_.PSObject.Properties.Name -contains 'UserPrincipalName' } | 
                Group-Object UserPrincipalName | Sort-Object Count -Descending | Select-Object -First 10 Name, Count 
            }
            else { @() }
            TopApplications    = if ($appNames.Count -gt 0) { 
                $Logs | Where-Object { $_.PSObject.Properties.Name -contains 'AppDisplayName' } | 
                Group-Object AppDisplayName | Sort-Object Count -Descending | Select-Object -First 10 Name, Count 
            }
            else { @() }
            TopLocations       = $Logs | Where-Object { $_.PSObject.Properties.Name -contains 'Location' } | 
            Group-Object Location | Sort-Object Count -Descending | Select-Object -First 10 Name, Count
        }
        
        # Calculate MFA usage if data available
        $mfaLogs = $Logs | Where-Object { $_.'Authentication requirement' }
        if ($mfaLogs.Count -gt 0) {
            $stats | Add-Member -MemberType NoteProperty -Name 'MFAUsageRate' -Value ([math]::Round((($mfaLogs | Where-Object { $_.'Authentication requirement' -eq 'multiFactorAuthentication' }).Count / $mfaLogs.Count) * 100, 2))
        }
        
        Write-Log "Statistics calculated successfully" -Level SUCCESS
        
        return $stats
    }
    catch {
        Write-Log "Error calculating statistics: $_" -Level ERROR
        return $null
    }
}

function Get-TenantInfoFromLogs {
    <#
    .SYNOPSIS
        Extracts tenant information from log entries
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Logs
    )
    
    $tenantInfo = [PSCustomObject]@{
        TenantId   = $null
        TenantName = 'Unknown'
        Domain     = 'Unknown'
    }
    
    # Handle empty logs
    if (-not $Logs -or $Logs.Count -eq 0) {
        Write-Log "No logs provided for tenant info extraction" -Level WARNING
        return $tenantInfo
    }
    
    $tenantInfo = [PSCustomObject]@{
        TenantId   = $null
        TenantName = $null
        Domain     = $null
    }
    
    # Try to get from CSV headers if available
    $firstLog = $Logs | Select-Object -First 1
    
    if ($firstLog.'Home tenant ID') {
        $tenantInfo.TenantId = $firstLog.'Home tenant ID'
    }
    
    if ($firstLog.'Home tenant name') {
        $tenantInfo.TenantName = $firstLog.'Home tenant name'
    }
    
    # Extract domain from UPN
    if ($firstLog.UserPrincipalName) {
        $domain = $firstLog.UserPrincipalName -replace '^.*@', ''
        $tenantInfo.Domain = $domain
        
        # Use domain as tenant name if not found
        if (-not $tenantInfo.TenantName) {
            $tenantInfo.TenantName = $domain -replace '\.onmicrosoft\.com$', ''
        }
    }
    
    return $tenantInfo
}

#endregion

#region User Agent Parsing

function Get-UserAgentInfo {
    <#
    .SYNOPSIS
        Returns user agent information, using existing Browser field if available
    #>
    param(
        [Parameter(Mandatory = $false)]
        [string]$UserAgent,
        
        [Parameter(Mandatory = $false)]
        [string]$ExistingBrowser
    )
    
    # If browser already exists in data, use it
    if (-not [string]::IsNullOrWhiteSpace($ExistingBrowser)) {
        return [PSCustomObject]@{
            Browser      = $ExistingBrowser
            RawUserAgent = $UserAgent
        }
    }
    
    # Otherwise return raw user agent only
    return [PSCustomObject]@{
        Browser      = ''
        RawUserAgent = if ($UserAgent) { $UserAgent } else { '' }
    }
}

#endregion


function Test-ValidLocation {
    <#
    .SYNOPSIS
        Validates if a location string contains meaningful data
    #>
    param(
        [Parameter(Mandatory = $false)]
        [string]$Location
    )
    
    # Check for null or whitespace
    if ([string]::IsNullOrWhiteSpace($Location)) {
        return $false
    }
    
    # Remove commas and whitespace to check if anything remains
    $cleanLocation = $Location -replace '[,\s]', ''
    
    # If nothing remains after removing commas/spaces, it's empty
    if ([string]::IsNullOrWhiteSpace($cleanLocation)) {
        return $false
    }
    
    return $true
}


#region Excel Report Generation

function Export-EntraReport {
    <#
    .SYNOPSIS
        Generates comprehensive Excel report with multiple sheets
    #>
    param(
        [Parameter(Mandatory = $true)]
        [array]$SignInLogs,
        
        [Parameter(Mandatory = $true)]
        [array]$RawSignInLogs,
        
        [Parameter(Mandatory = $false)]
        [array]$AuditLogs,
        
        [Parameter(Mandatory = $true)]
        [object]$Statistics,
        
        [Parameter(Mandatory = $true)]
        [object]$TenantInfo,
        
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Detections,
        
        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )
    
    Write-Log "Generating Excel report: $OutputPath" -Level INFO
    
    try {
        # Remove existing file if present
        if (Test-Path $OutputPath -PathType Leaf) {
            try {
                # Check if file is locked by trying to open exclusively
                $fileStream = $null
                try {
                    $fileStream = [System.IO.File]::Open($OutputPath, 'Open', 'Read', 'None')
                    $fileStream.Close()
                    $fileStream.Dispose()
                }
                catch {
                    throw "File is currently open in another application. Please close it and try again: $OutputPath"
                }
                finally {
                    if ($fileStream) {
                        $fileStream.Dispose()
                    }
                }
                
                # Now remove the file
                Remove-Item $OutputPath -Force -ErrorAction Stop
                Write-Log "Removed existing file: $OutputPath" -Level INFO
            }
            catch {
                Write-Log "Error: Could not remove existing file: $_" -Level ERROR
                throw "Cannot overwrite existing file. $_"
            }
        }
        elseif (Test-Path $OutputPath -PathType Container) {
            throw "Output path is a directory, not a file: $OutputPath"
        }
        
        # Sheet 1: Sign In Logs (Filtered with Flags)
        Write-Log "Creating Sign In Logs sheet..." -Level INFO
        
        # Build filtered logs with proper column order
        $filteredLogs = $SignInLogs | ForEach-Object {
            $log = $_
            $uaInfo = Get-UserAgentInfo -UserAgent $log.UserAgent -ExistingBrowser $log.Browser
            
            # Helper function to sanitize cell values for Excel
            $sanitizeCell = {
                param($value)
                if ($null -eq $value -or [string]::IsNullOrWhiteSpace($value)) { return '' }
                return [string]$value
            }
            
            # Helper to safely get property value
            $safeGet = {
                param($obj, $propName)
                try {
                    if ($obj.PSObject.Properties.Name -contains $propName) {
                        return $obj.$propName
                    }
                }
                catch { }
                return $null
            }
            
            # Create ordered object with EXACT column order
            $ordered = [ordered]@{
                'Date (UTC)'                             = & $sanitizeCell (& $safeGet $log 'CreatedDateTime')
                'Date (Local)'                           = if (& $safeGet $log 'CreatedDateTime') { 
                    try {
                        $utcTime = [DateTime]::Parse($log.CreatedDateTime).ToUniversalTime()
                        $localTime = [System.TimeZoneInfo]::ConvertTimeFromUtc($utcTime, [System.TimeZoneInfo]::Local)
                        $localTime.ToString('yyyy-MM-dd HH:mm:ss')
                    }
                    catch { '' }
                }
                else { '' }
                'Flag'                                   = & $sanitizeCell (& $safeGet $log 'Detection_Flag')
                'UserDisplayName'                        = & $sanitizeCell (& $safeGet $log 'UserDisplayName')
                'UserPrincipalName'                      = & $sanitizeCell (& $safeGet $log 'UserPrincipalName')
                'Session ID'                             = & $sanitizeCell (& $safeGet $log 'Session ID')
                'IP Address'                             = & $sanitizeCell (& $safeGet $log 'IPAddress')
                'IP address (seen by resource)'          = & $sanitizeCell (& $safeGet $log 'IP address (seen by resource)')
                'Autonomous system number'               = & $sanitizeCell (& $safeGet $log 'Autonomous system number')
                'Location'                               = & $sanitizeCell (& $safeGet $log 'Location')
                'Browser'                                = & $sanitizeCell (& $safeGet $log 'Browser')
                'Operating System'                       = & $sanitizeCell (& $safeGet $log 'DeviceOS')
                'ClientAppUsed'                          = & $sanitizeCell (& $safeGet $log 'ClientAppUsed')
                'AppDisplayName'                         = & $sanitizeCell (& $safeGet $log 'AppDisplayName')
                'Resource'                               = & $sanitizeCell (& $safeGet $log 'Resource')
                'Status'                                 = & $sanitizeCell (& $safeGet $log 'Status')
                'Sign-in error code'                     = & $sanitizeCell (& $safeGet $log 'Sign-in error code')
                'Failure reason'                         = & $sanitizeCell (& $safeGet $log 'Failure reason')
                'Auth Requirement'                       = & $sanitizeCell (& $safeGet $log 'Authentication requirement')
                'MFA Result'                             = & $sanitizeCell (& $safeGet $log 'Multifactor authentication result')
                'Multifactor authentication auth method' = & $sanitizeCell (& $safeGet $log 'Multifactor authentication auth method')
                'Multifactor authentication result'      = & $sanitizeCell (& $safeGet $log 'Multifactor authentication result')
                'Conditional Access'                     = & $sanitizeCell (& $safeGet $log 'Conditional Access')
                'User Agent'                             = & $sanitizeCell (& $safeGet $log 'UserAgent')
            }
             
            
            [PSCustomObject]$ordered
        }
        
        # Remove empty columns (columns with no data in any row)
        # EXCEPTION: Always keep 'Flag' column even if empty
        Write-Log "Removing empty columns from Sign In Logs..." -Level INFO
        if ($filteredLogs.Count -gt 0) {
            $columnsToKeep = @()
            $firstLog = $filteredLogs[0]
            
            foreach ($prop in $firstLog.PSObject.Properties) {
                $columnName = $prop.Name
                $hasData = $false
                
                # CRITICAL: Always keep Flag column even if empty
                if ($columnName -eq 'Flag') {
                    $columnsToKeep += $columnName
                    Write-Verbose "Keeping Flag column (required even if empty)"
                    continue
                }
                
                # Check if any row has non-empty data for this column
                foreach ($log in $filteredLogs) {
                    $value = $log.$columnName
                    if (-not [string]::IsNullOrWhiteSpace($value)) {
                        $hasData = $true
                        break
                    }
                }
                
                if ($hasData) {
                    $columnsToKeep += $columnName
                }
                else {
                    Write-Verbose "Removing empty column: $columnName"
                }
            }
            
            # Rebuild filteredLogs with only non-empty columns (always includes Flag)
            $filteredLogs = $filteredLogs | Select-Object -Property $columnsToKeep
        }

        # Log excluded fields warning
        $includedFields = @('Date (UTC)', 'Date (Local)', 'Flag', 'UserDisplayName', 'UserPrincipalName', 
            'Session ID', 'IP Address', 'IP address (seen by resource)', 
            'Autonomous system number', 'Location', 'Browser', 'Operating System', 
            'ClientAppUsed', 'AppDisplayName', 'Resource', 'Status', 
            'Sign-in error code', 'Failure reason', 'Auth Requirement', 'MFA Result', 
            'Multifactor authentication auth method', 'Multifactor authentication result', 
            'Conditional Access', 'User Agent')
        
        $allSourceFields = @()
        if ($SignInLogs.Count -gt 0) {
            $allSourceFields = $SignInLogs[0].PSObject.Properties.Name
        }
        
        $excludedFieldsList = $allSourceFields | Where-Object { $includedFields -notcontains $_ -and $_ -notmatch '^(VPN_|Proxy_|Tor_|Relay_|IP_|Detection_)' }
        
        if ($excludedFieldsList.Count -gt 0) {
            Write-Log "Note: Excluded $($excludedFieldsList.Count) fields from Sign In Logs sheet (available in Raw Data sheet)" -Level INFO
        }
        
        # Validate and deduplicate using RAW DATA (before field filtering)
        Write-Log "Validating and deduplicating data using Raw Data comparison..." -Level INFO
        
        # Create lookup hashtable from raw data for duplicate detection
        $rawDataLookup = @{}
        $rawOriginalCount = $RawSignInLogs.Count
        
        for ($i = 0; $i -lt $RawSignInLogs.Count; $i++) {
            $rawLog = $RawSignInLogs[$i]
            
            # Create hash key from ALL fields in raw data
            $hashParts = @()
            foreach ($prop in ($rawLog.PSObject.Properties | Sort-Object Name)) {
                $val = if ($prop.Value) { $prop.Value.ToString() } else { '' }
                $hashParts += "$($prop.Name):$val"
            }
            $hashKey = $hashParts -join '|'
            
            # Track first occurrence only
            if (-not $rawDataLookup.ContainsKey($hashKey)) {
                $rawDataLookup[$hashKey] = $i
            }
        }
        
        # Filter both filteredLogs, SignInLogs, and RawSignInLogs to keep only unique rows
        $uniqueIndices = $rawDataLookup.Values | Sort-Object
        $filteredLogs = @($uniqueIndices | ForEach-Object { $filteredLogs[$_] })
        $SignInLogs = @($uniqueIndices | ForEach-Object { $SignInLogs[$_] })
        $RawSignInLogs = @($uniqueIndices | ForEach-Object { $RawSignInLogs[$_] })
        
        $duplicatesRemoved = $rawOriginalCount - $filteredLogs.Count
        if ($duplicatesRemoved -gt 0) {
            Write-Log "Removed $duplicatesRemoved duplicate rows (based on Raw Data comparison)" -Level WARNING
        }
        
        # Export with header formatting and conditional formatting for flags
        $excelParams = @{
            Path          = $OutputPath
            WorksheetName = 'Sign In Logs'
            AutoSize      = $true
            AutoFilter    = $true
            FreezeTopRow  = $true
            BoldTopRow    = $true
            StartRow      = 1
        }
        
        try {
            # Excel limits: 1,048,576 rows x 16,384 columns
            $excelRowLimit = 1048576
            $excelColLimit = 16384
            
            if ($filteredLogs.Count -ge ($excelRowLimit - 1)) {
                Write-Log "CRITICAL WARNING: Dataset has $($filteredLogs.Count) rows, at or exceeding Excel row limit" -Level ERROR
                Write-Log "Excel maximum is $excelRowLimit rows (including header row)" -Level ERROR
                Write-Log "Truncating to $($excelRowLimit - 2) data rows to fit within limits" -Level WARNING
                Write-Log "Consider filtering your date range or analyzing data in smaller batches" -Level WARNING
                Write-Host "`n!!! DATA TRUNCATION WARNING !!!" -ForegroundColor Red
                Write-Host "Your dataset exceeds Excel's row limit. Only the first $($excelRowLimit - 2) rows will be included." -ForegroundColor Yellow
                Write-Host "Total rows: $($filteredLogs.Count) | Included rows: $($excelRowLimit - 2) | Excluded rows: $($filteredLogs.Count - ($excelRowLimit - 2))" -ForegroundColor Yellow
                Write-Host ""
                
                $filteredLogs = $filteredLogs | Select-Object -First ($excelRowLimit - 2)
            }
            elseif ($filteredLogs.Count -gt ($excelRowLimit * 0.9)) {
                Write-Log "WARNING: Dataset has $($filteredLogs.Count) rows, approaching Excel row limit of $excelRowLimit" -Level WARNING
                Write-Log "Consider filtering your date range if you need to add more data" -Level WARNING
            }
            
            # Check column count
            if ($filteredLogs.Count -gt 0) {
                $columnCount = ($filteredLogs[0].PSObject.Properties | Measure-Object).Count
                if ($columnCount -ge $excelColLimit) {
                    Write-Log "WARNING: Dataset has $columnCount columns, exceeding Excel column limit of $excelColLimit" -Level WARNING
                    throw "Dataset has too many columns for Excel export. Please reduce fields."
                }
            }
            
            $excel = $filteredLogs | Export-Excel @excelParams -PassThru
            
            if (-not $excel) {
                throw "Failed to create Excel package"
            }
            
            $worksheet = $excel.Workbook.Worksheets['Sign In Logs']
            
            if (-not $worksheet) {
                throw "Failed to access Sign In Logs worksheet"
            }
            
            # Apply blue header background to Sign In Logs sheet
            $worksheet.Cells["1:1"].Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
            $worksheet.Cells["1:1"].Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::LightSteelBlue)
        }
        catch {
            Write-Log "Error creating Sign In Logs sheet: $_" -Level ERROR
            throw "Failed to create Excel file with conditional formatting. Error: $_"
        }
        
        # Apply conditional formatting to Flag column with row coloring and rich text
        try {
            $flagColumnLetter = 'C'
            $flagColumnIndex = 3
            $dataStartRow = 2
            $dataEndRow = $filteredLogs.Count + 1
            
            Write-Log "Applying flag cell formatting to $($filteredLogs.Count) rows..." -Level INFO
            Write-Verbose "DEBUG: Flag column index: $flagColumnIndex, Data range: $dataStartRow to $dataEndRow"
            
            $flagsProcessed = 0
            $flagsColored = 0
            
            # Iterate through each data row and apply formatting
            for ($row = $dataStartRow; $row -le $dataEndRow; $row++) {
                $dataIndex = $row - 2
                
                # Ensure we're within array bounds
                if ($dataIndex -lt 0 -or $dataIndex -ge $filteredLogs.Count) {
                    Write-Verbose "DEBUG Row $row - Out of bounds (dataIndex: $dataIndex, Count: $($filteredLogs.Count))"
                    continue
                }
                
                # Get flag value from filtered logs
                $flagValue = $null
                try {
                    if ($filteredLogs[$dataIndex].PSObject.Properties.Name -contains 'Flag') {
                        $flagValue = $filteredLogs[$dataIndex].'Flag'
                    }
                }
                catch {
                    Write-Verbose "DEBUG Row $row - Could not read Flag property: $_"
                    continue
                }
                
                # Skip rows with no flag
                if ([string]::IsNullOrWhiteSpace($flagValue)) {
                    # turned off for now -- only turn on when needed
                    # Write-Verbose "DEBUG Row $row - Empty flag value"
                    continue
                }
                
                Write-Verbose "DEBUG Row $row - Found flag '$flagValue'"
                $flagsProcessed++
                
                # Get severity from SignInLogs (synced after deduplication)
                $severityValue = ''
                
                try {
                    # After deduplication, indices are synced between filteredLogs and SignInLogs
                    if ($dataIndex -ge 0 -and $dataIndex -lt $SignInLogs.Count) {
                        $originalLog = $SignInLogs[$dataIndex]
                        
                        if ($originalLog -and $originalLog.PSObject.Properties.Name -contains 'Detection_Severity') {
                            $severityValue = $originalLog.Detection_Severity
                            Write-Verbose "DEBUG Row $row - Severity = '$severityValue'"
                        }
                        else {
                            Write-Verbose "DEBUG Row $row - No Detection_Severity property found in SignInLogs"
                        }
                    }
                    else {
                        Write-Verbose "DEBUG Row $row - Invalid index ($dataIndex / $($SignInLogs.Count))"
                    }
                }
                catch {
                    Write-Verbose "DEBUG Row $row - Error accessing Detection_Severity: $_"
                    continue
                }
                
                # Skip if no severity
                if ([string]::IsNullOrWhiteSpace($severityValue)) {
                    Write-Verbose "DEBUG Row $row - Empty severity, skipping formatting"
                    continue
                }
                
                # Determine color based on severity
                $bgColor = $null
                switch ($severityValue) {
                    'High' {
                        $bgColor = [System.Drawing.Color]::FromArgb(255, 199, 206)
                    }
                    'Medium' {
                        $bgColor = [System.Drawing.Color]::FromArgb(255, 235, 156)
                    }
                    'Low' {
                        $bgColor = [System.Drawing.Color]::FromArgb(255, 255, 220)
                    }
                }
                
                if (-not $bgColor) {
                    continue
                }
                
                # Apply background color to ENTIRE ROW
                try {
                    $lastColumn = $worksheet.Dimension.End.Column
                    $rowRange = $worksheet.Cells[$row, 1, $row, $lastColumn]
                    $rowRange.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                    $rowRange.Style.Fill.BackgroundColor.SetColor($bgColor)
                    $flagsColored++
                    Write-Verbose "DEBUG Row $row - Successfully colored with $($bgColor.Name)"
                }
                catch {
                    Write-Verbose "DEBUG Row $row - Error coloring row: $_"
                }
                
                # Format flag cell with borders and rich text
                try {
                    $flagCell = $worksheet.Cells[$row, $flagColumnIndex]
                    
                    # Apply borders to flag cell
                    $flagCell.Style.Border.Top.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                    $flagCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                    $flagCell.Style.Border.Left.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                    $flagCell.Style.Border.Right.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                    $flagCell.Style.Border.BorderAround([OfficeOpenXml.Style.ExcelBorderStyle]::Medium, [System.Drawing.Color]::Black)
                    
                    # Apply rich text formatting
                    $flagCell.IsRichText = $true
                    $flagCell.RichText.Clear()
                    
                    # Parse flag value: "Rule Name [1]" or "Rule Name [1]; Another Rule [2]"
                    $flagParts = $flagValue -split ';'
                    
                    $isFirst = $true
                    foreach ($part in $flagParts) {
                        $trimmedPart = $part.Trim()
                        
                        if ([string]::IsNullOrWhiteSpace($trimmedPart)) {
                            continue
                        }
                        
                        if (-not $isFirst) {
                            # Add separator
                            $separator = $flagCell.RichText.Add('; ')
                            $separator.Bold = $false
                            $separator.Size = 10
                        }
                        $isFirst = $false
                        
                        # Match pattern: "Text [Number]"
                        if ($trimmedPart -match '^(.+?)\s*\[(\d+)\]$') {
                            $ruleName = $matches[1].Trim()
                            $incidentNum = $matches[2]
                            
                            # Add rule name in bold
                            $ruleText = $flagCell.RichText.Add($ruleName)
                            $ruleText.Bold = $true
                            $ruleText.Size = 11
                            
                            # Add space
                            $space = $flagCell.RichText.Add(' ')
                            $space.Bold = $false
                            $space.Size = 9
                            
                            # Add [number] in smaller font
                            $bracketText = $flagCell.RichText.Add("[$incidentNum]")
                            $bracketText.Bold = $false
                            $bracketText.Size = 8
                        }
                        else {
                            # Fallback: add as bold text
                            $fallbackText = $flagCell.RichText.Add($trimmedPart)
                            $fallbackText.Bold = $true
                            $fallbackText.Size = 11
                        }
                    }
                }
                catch {
                    Write-Log "Warning: Could not format flag cell at row $row : $_" -Level WARNING
                }
            }
            
            Write-Log "Flag cell formatting completed" -Level SUCCESS
        }
        catch {
            Write-Log "Error during conditional formatting: $_" -Level WARNING
        }
        finally {
            # Always close the Excel package
            if ($excel) {
                Close-ExcelPackage $excel
            }
        }
        
        # Sheet 2: Audit Logs (if available) - CREATE NOW to ensure position 2
        if ($AuditLogs -and $AuditLogs.Count -gt 0) {
            Write-Log "Creating Audit Logs sheet (Sheet #2)..." -Level INFO
            
            try {
                # Check for row limit
                if ($AuditLogs.Count -ge ($excelRowLimit - 1)) {
                    Write-Log "WARNING: Audit logs exceed Excel row limit. Truncating to $($excelRowLimit - 2) rows" -Level WARNING
                    $AuditLogs = $AuditLogs | Select-Object -First ($excelRowLimit - 2)
                }
                
                # Export and format Audit Logs sheet
                $auditExcel = $AuditLogs | Export-Excel -Path $OutputPath -WorksheetName 'Audit Logs' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -PassThru -ErrorAction Stop
                
                if (-not $auditExcel) {
                    throw "Export-Excel returned null package"
                }
                
                $auditSheet = $auditExcel.Workbook.Worksheets['Audit Logs']
                
                if ($auditSheet) {
                    # Format header with lavender background
                    try {
                        $headerRange = $auditSheet.Cells["1:1"]
                        $headerRange.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                        $headerRange.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::Lavender)
                        $headerRange.Style.Font.Bold = $true
                        Write-Verbose "Audit Logs header formatted successfully"
                    }
                    catch {
                        Write-Log "WARNING: Could not format Audit Logs header: $_" -Level WARNING
                    }
                }
                
                Close-ExcelPackage $auditExcel
                Write-Log "Audit Logs sheet created with $($AuditLogs.Count) records at position 2" -Level SUCCESS
            }
            catch {
                Write-Log "ERROR: Failed to create Audit Logs sheet: $_" -Level ERROR
                # Continue without audit logs - don't fail entire report
            }
        }
        
        # Sheet 3: Statistics (Combined)
        Write-Log "Creating Statistics sheet..." -Level INFO
        
        # Sheet 2: Statistics (Combined)
        Write-Log "Creating Statistics sheet..." -Level INFO
        
        # Build comprehensive statistics data with NEW LAYOUT (data shifted left)
        $statisticsData = @()
        
        # Usernames - Top 5 and Bottom 5
        $statisticsData += [PSCustomObject]@{'Name' = 'USERNAMES - TOP 5 MOST ACTIVE'; 'Count' = '#' }
        $allUsersByUPN = $SignInLogs | Group-Object UserPrincipalName | Sort-Object Count -Descending
        $topUsersByUPN = $allUsersByUPN | Select-Object -First 5
        foreach ($item in $topUsersByUPN) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        $statisticsData += [PSCustomObject]@{'Name' = 'USERNAMES - BOTTOM 5 LEAST ACTIVE'; 'Count' = '#' }
        $bottomUsersByUPN = $allUsersByUPN | Select-Object -Last 5
        foreach ($item in $bottomUsersByUPN) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        
        # Applications - Top 5 and Bottom 5
        $statisticsData += [PSCustomObject]@{'Name' = 'APPLICATIONS - TOP 5 MOST USED'; 'Count' = '#' }
        $allApps = $SignInLogs | Group-Object AppDisplayName | Sort-Object Count -Descending
        $topApps = $allApps | Select-Object -First 5
        foreach ($item in $topApps) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        $statisticsData += [PSCustomObject]@{'Name' = 'APPLICATIONS - BOTTOM 5 LEAST USED'; 'Count' = '#' }
        $bottomApps = $allApps | Select-Object -Last 5
        foreach ($item in $bottomApps) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        
        # Locations - Top 5 and Bottom 5
        $statisticsData += [PSCustomObject]@{'Name' = 'LOCATIONS - TOP 5 MOST COMMON'; 'Count' = '#' }
        $allLocs = $SignInLogs | Group-Object Location | Sort-Object Count -Descending
        $topLocs = $allLocs | Select-Object -First 5
        foreach ($item in $topLocs) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        $statisticsData += [PSCustomObject]@{'Name' = 'LOCATIONS - BOTTOM 5 LEAST COMMON'; 'Count' = '#' }
        $bottomLocs = $allLocs | Select-Object -Last 5
        foreach ($item in $bottomLocs) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        
        # Browsers - Top 5 and Bottom 5
        $statisticsData += [PSCustomObject]@{'Name' = 'BROWSERS - TOP 5 MOST USED'; 'Count' = '#' }
        $allBrowsers = $SignInLogs | Group-Object Browser | Sort-Object Count -Descending
        $topBrowsers = $allBrowsers | Select-Object -First 5
        foreach ($item in $topBrowsers) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        $statisticsData += [PSCustomObject]@{'Name' = 'BROWSERS - BOTTOM 5 LEAST USED'; 'Count' = '#' }
        $bottomBrowsers = $allBrowsers | Select-Object -Last 5
        foreach ($item in $bottomBrowsers) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        
        # IP Addresses - Top 5 and Bottom 5
        $statisticsData += [PSCustomObject]@{'Name' = 'IP ADDRESSES - TOP 5 MOST ACTIVE'; 'Count' = '#' }
        $allIPs = $SignInLogs | Group-Object IPAddress | Sort-Object Count -Descending
        $topIPs = $allIPs | Select-Object -First 5
        foreach ($item in $topIPs) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        $statisticsData += [PSCustomObject]@{'Name' = ''; 'Count' = '' }
        $statisticsData += [PSCustomObject]@{'Name' = 'IP ADDRESSES - BOTTOM 5 LEAST ACTIVE'; 'Count' = '#' }
        $bottomIPs = $allIPs | Select-Object -Last 5
        foreach ($item in $bottomIPs) {
            $statisticsData += [PSCustomObject]@{'Name' = $item.Name; 'Count' = $item.Count }
        }
        
        # Export Statistics sheet WITHOUT headers
        $statsExcel = $statisticsData | Export-Excel -Path $OutputPath -WorksheetName 'Statistics' -AutoSize -NoHeader -PassThru
        $statsSheet = $statsExcel.Workbook.Worksheets['Statistics']
        
        # Set column widths for NEW LAYOUT
        $statsSheet.Column(1).Width = 55
        $statsSheet.Column(2).Width = 15
        
        # Format rows with enhanced styling for NEW LAYOUT
        for ($row = 1; $row -le $statisticsData.Count; $row++) {
            $nameCell = $statsSheet.Cells[$row, 1]
            $countCell = $statsSheet.Cells[$row, 2]
            
            # Check if this is a section header (contains "TOP" or "BOTTOM" or "MOST" or "LEAST")
            $nameValue = if ($nameCell.Value) { $nameCell.Value.ToString() } else { '' }
            $isHeader = $nameValue -match '(TOP|BOTTOM|MOST|LEAST|USERNAMES|APPLICATIONS|LOCATIONS|BROWSERS|IP ADDRESSES)'
            
            if ($isHeader -and -not [string]::IsNullOrWhiteSpace($nameValue)) {
                # Section header row - style both columns
                $nameCell.Style.Font.Bold = $true
                $nameCell.Style.Font.Size = 11
                $nameCell.Style.Font.Color.SetColor([System.Drawing.Color]::White)
                $nameCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $nameCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(70, 130, 180))
                $nameCell.Style.HorizontalAlignment = [OfficeOpenXml.Style.ExcelHorizontalAlignment]::Left
                
                $countCell.Style.Font.Bold = $true
                $countCell.Style.Font.Size = 11
                $countCell.Style.Font.Color.SetColor([System.Drawing.Color]::White)
                $countCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $countCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(70, 130, 180))
                $countCell.Style.HorizontalAlignment = [OfficeOpenXml.Style.ExcelHorizontalAlignment]::Center
                
                # Borders for header row
                $nameCell.Style.Border.Top.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $nameCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $nameCell.Style.Border.Left.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $nameCell.Style.Border.Right.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Thin
                
                $countCell.Style.Border.Top.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $countCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $countCell.Style.Border.Right.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
            }
            elseif (-not [string]::IsNullOrWhiteSpace($nameValue)) {
                # Data row - subtle styling
                $nameCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $nameCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(240, 248, 255))
                $nameCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Hair
                $nameCell.Style.Border.Bottom.Color.SetColor([System.Drawing.Color]::LightGray)
                
                $countCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $countCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(240, 248, 255))
                $countCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Hair
                $countCell.Style.Border.Bottom.Color.SetColor([System.Drawing.Color]::LightGray)
                $countCell.Style.HorizontalAlignment = [OfficeOpenXml.Style.ExcelHorizontalAlignment]::Right
            }
        }
        
        Close-ExcelPackage $statsExcel
        
        # Sheet 3: Details Dashboard
        Write-Log "Creating Details Dashboard sheet..." -Level INFO
        
        # Create structured details data with NEW LAYOUT (data shifted left)
        $detailsData = @(
            [PSCustomObject]@{'Metric' = 'REPORT INFORMATION'; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'Report Generated'; 'Value' = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') }
            [PSCustomObject]@{'Metric' = 'Analysis Tool'; 'Value' = 'M365EntraHunter v1.0.0' }
            [PSCustomObject]@{'Metric' = ''; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'TENANT INFORMATION'; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'Tenant Name'; 'Value' = $TenantInfo.TenantName }
            [PSCustomObject]@{'Metric' = 'Tenant ID'; 'Value' = $TenantInfo.TenantId }
            [PSCustomObject]@{'Metric' = 'Primary Domain'; 'Value' = $TenantInfo.Domain }
            [PSCustomObject]@{'Metric' = ''; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'ANALYSIS SCOPE'; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'Date Range'; 'Value' = "$($Statistics.DateRange.Start) to $($Statistics.DateRange.End)" }
            [PSCustomObject]@{'Metric' = 'Total Events Analyzed'; 'Value' = $Statistics.TotalEvents }
            [PSCustomObject]@{'Metric' = 'Unique Users'; 'Value' = $Statistics.UniqueUsers }
            [PSCustomObject]@{'Metric' = 'Unique IP Addresses'; 'Value' = $Statistics.UniqueIPs }
            [PSCustomObject]@{'Metric' = 'Unique Applications'; 'Value' = $Statistics.UniqueApplications }
            [PSCustomObject]@{'Metric' = ''; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'AUTHENTICATION RESULTS'; 'Value' = '' }
            [PSCustomObject]@{'Metric' = 'Successful Sign-Ins'; 'Value' = $Statistics.SuccessfulSignIns }
            [PSCustomObject]@{'Metric' = 'Failed Sign-Ins'; 'Value' = $Statistics.FailedSignIns }
        )
        
        if ($Statistics.MFAUsageRate) {
            $detailsData += [PSCustomObject]@{'Metric' = 'MFA Usage Rate'; 'Value' = "$($Statistics.MFAUsageRate)%" }
        }
        
        $detailsData += [PSCustomObject]@{'Metric' = ''; 'Value' = '' }
        $detailsData += [PSCustomObject]@{'Metric' = 'THREAT DETECTION'; 'Value' = '' }
        $detailsData += [PSCustomObject]@{'Metric' = 'Total Detections'; 'Value' = $Detections.Count }
        
        if ($Detections.Count -gt 0) {
            $highSeverity = ($Detections | Where-Object { $_.Severity -eq 'High' }).Count
            $mediumSeverity = ($Detections | Where-Object { $_.Severity -eq 'Medium' }).Count
            $lowSeverity = ($Detections | Where-Object { $_.Severity -eq 'Low' }).Count
            
            $detailsData += [PSCustomObject]@{'Metric' = 'High Severity'; 'Value' = $highSeverity }
            $detailsData += [PSCustomObject]@{'Metric' = 'Medium Severity'; 'Value' = $mediumSeverity }
            $detailsData += [PSCustomObject]@{'Metric' = 'Low Severity'; 'Value' = $lowSeverity }
        }
        
        # Export Details sheet WITHOUT headers
        $detailsExcel = $detailsData | Export-Excel -Path $OutputPath -WorksheetName 'Details' -AutoSize -NoHeader -PassThru
        $detailsSheet = $detailsExcel.Workbook.Worksheets['Details']
        
        # Set column widths for NEW LAYOUT
        $detailsSheet.Column(1).Width = 40
        $detailsSheet.Column(2).Width = 50
        
        # Format section headers and data rows with enhanced styling for NEW LAYOUT
        for ($row = 1; $row -le $detailsData.Count; $row++) {
            $metricCell = $detailsSheet.Cells[$row, 1]
            $valueCell = $detailsSheet.Cells[$row, 2]
            
            # Check if this is a section header (all caps or specific sections)
            $metricValue = if ($metricCell.Value) { $metricCell.Value.ToString() } else { '' }
            $isHeader = $metricValue -match '^[A-Z\s]+$' -and $metricValue.Length -gt 5
            
            if ($isHeader -and -not [string]::IsNullOrWhiteSpace($metricValue)) {
                # Section header row - style both columns
                $metricCell.Style.Font.Bold = $true
                $metricCell.Style.Font.Size = 11
                $metricCell.Style.Font.Color.SetColor([System.Drawing.Color]::White)
                $metricCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $metricCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(184, 134, 11))
                $metricCell.Style.HorizontalAlignment = [OfficeOpenXml.Style.ExcelHorizontalAlignment]::Left
                
                $valueCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $valueCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(184, 134, 11))
                
                # Borders for header row
                $metricCell.Style.Border.Top.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $metricCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $metricCell.Style.Border.Left.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $metricCell.Style.Border.Right.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Thin
                
                $valueCell.Style.Border.Top.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $valueCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
                $valueCell.Style.Border.Right.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Medium
            }
            elseif (-not [string]::IsNullOrWhiteSpace($metricValue)) {
                # Data row - subtle styling
                $metricCell.Style.Font.Bold = $true
                $metricCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $metricCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(245, 245, 220))
                $metricCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Hair
                $metricCell.Style.Border.Bottom.Color.SetColor([System.Drawing.Color]::LightGray)
                
                $valueCell.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
                $valueCell.Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(255, 250, 240))
                $valueCell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Hair
                $valueCell.Style.Border.Bottom.Color.SetColor([System.Drawing.Color]::LightGray)
                $valueCell.Style.HorizontalAlignment = [OfficeOpenXml.Style.ExcelHorizontalAlignment]::Left
            }
        }
        
        Close-ExcelPackage $detailsExcel
        
        # Sheet: Raw Data (Original unprocessed data - preserved for integrity)
        Write-Log "Creating Raw Data sheet (unprocessed original data)..." -Level INFO
        $rawExcel = $RawSignInLogs | Export-Excel -Path $OutputPath -WorksheetName 'Raw Data' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -PassThru
        $rawSheet = $rawExcel.Workbook.Worksheets['Raw Data']
        $rawSheet.Cells["1:1"].Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
        $rawSheet.Cells["1:1"].Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::LightGray)
        
        # Add data integrity note (suppress output)
        $null = $rawSheet.Cells["A1"].AddComment("This sheet contains the original unmodified sign-in log data for integrity verification.", "M365EntraHunter")
        
        Close-ExcelPackage $rawExcel
        
        Write-Log "Excel report generated successfully" -Level SUCCESS
    }
    catch {
        Write-Log "Failed to generate Excel report: $_" -Level ERROR
        throw
    }
}

#endregion

#region HTML Report Generation

function Export-HTMLReport {
    <#
    .SYNOPSIS
        Generates HTML summary report
    #>
    param(
        [Parameter(Mandatory = $true)]
        [object]$Statistics,
        
        [Parameter(Mandatory = $true)]
        [object]$TenantInfo,
        
        [Parameter(Mandatory = $true)]
        [array]$Detections,
        
        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )
    
    Write-Log "Generating HTML report: $OutputPath" -Level INFO
    
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>M365 Entra Hunter Report - $($TenantInfo.TenantName)</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #0078d4;
            border-bottom: 3px solid #0078d4;
            padding-bottom: 10px;
        }
        h2 {
            color: #323130;
            margin-top: 30px;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }
        .summary-card {
            background-color: #f8f9fa;
            padding: 20px;
            border-radius: 4px;
            border-left: 4px solid #0078d4;
        }
        .summary-card h3 {
            margin: 0 0 10px 0;
            color: #605e5c;
            font-size: 14px;
            text-transform: uppercase;
        }
        .summary-card .value {
            font-size: 32px;
            font-weight: bold;
            color: #323130;
        }
        .critical { border-left-color: #d13438; }
        .warning { border-left-color: #ffaa44; }
        .success { border-left-color: #107c10; }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        th {
            background-color: #0078d4;
            color: white;
            padding: 12px;
            text-align: left;
        }
        td {
            padding: 10px;
            border-bottom: 1px solid #edebe9;
        }
        tr:hover {
            background-color: #f8f9fa;
        }
        .footer {
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #edebe9;
            text-align: center;
            color: #605e5c;
            font-size: 12px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>M365 Entra Hunter Analysis Report</h1>
        
        <div style="background-color: #f0f0f0; padding: 15px; border-radius: 4px; margin: 20px 0;">
            <strong>Tenant:</strong> $($TenantInfo.TenantName) ($($TenantInfo.Domain))<br>
            <strong>Tenant ID:</strong> $($TenantInfo.TenantId)<br>
            <strong>Report Generated:</strong> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        </div>
        
        <h2>Overview</h2>
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Total Events</h3>
                <div class="value">$($Statistics.TotalEvents)</div>
            </div>
            <div class="summary-card success">
                <h3>Successful Sign-Ins</h3>
                <div class="value">$($Statistics.SuccessfulSignIns)</div>
            </div>
            <div class="summary-card warning">
                <h3>Failed Sign-Ins</h3>
                <div class="value">$($Statistics.FailedSignIns)</div>
            </div>
            <div class="summary-card critical">
                <h3>Detections</h3>
                <div class="value">$($Detections.Count)</div>
            </div>
        </div>
        
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Unique Users</h3>
                <div class="value">$($Statistics.UniqueUsers)</div>
            </div>
            <div class="summary-card">
                <h3>Unique IPs</h3>
                <div class="value">$($Statistics.UniqueIPs)</div>
            </div>
            <div class="summary-card">
                <h3>Unique Applications</h3>
                <div class="value">$($Statistics.UniqueApplications)</div>
            </div>
            <div class="summary-card success">
                <h3>Success Rate</h3>
                <div class="value">$(if ($Statistics.TotalEvents -gt 0) { "$([math]::Round(($Statistics.SuccessfulSignIns / $Statistics.TotalEvents) * 100, 1))%" } else { "0%" })</div>
            </div>
        </div>
        
        <h2>Top Users by Sign-In Activity</h2>
        <table>
            <thead>
                <tr>
                    <th>User</th>
                    <th>Sign-In Count</th>
                </tr>
            </thead>
            <tbody>
"@
    
    foreach ($user in $Statistics.TopUsers) {
        $html += @"
                <tr>
                    <td>$($user.Name)</td>
                    <td>$($user.Count)</td>
                </tr>
"@
    }
    
    $html += @"
            </tbody>
        </table>
        
        <h2>Top Applications</h2>
        <table>
            <thead>
                <tr>
                    <th>Application</th>
                    <th>Usage Count</th>
                </tr>
            </thead>
            <tbody>
"@
    
    foreach ($app in $Statistics.TopApplications) {
        $html += @"
                <tr>
                    <td>$($app.Name)</td>
                    <td>$($app.Count)</td>
                </tr>
"@
    }
    
    $html += @"
            </tbody>
        </table>
        
        <div class="footer">
            Generated by M365EntraHunter | Analysis Period: $($Statistics.DateRange.Start) to $($Statistics.DateRange.End)
        </div>
    </div>
</body>
</html>
"@
    
    try {
        $html | Out-File -FilePath $OutputPath -Encoding UTF8 -Force
        Write-Log "HTML report generated successfully" -Level SUCCESS
    }
    catch {
        Write-Log "Failed to generate HTML report: $_" -Level ERROR
    }
}

#endregion



function Resolve-OutputPath {
    <#
    .SYNOPSIS
        Resolves and validates the output file path
    #>
    param(
        [Parameter(Mandatory = $false)]
        [string]$Path,
        
        [Parameter(Mandatory = $true)]
        [string]$TenantName
    )
    
    # Generate filename component
    $sanitizedTenantName = $TenantName -replace '[^\w\-]', '_'
    $sanitizedTenantName = $sanitizedTenantName -replace '_{2,}', '_'
    $sanitizedTenantName = $sanitizedTenantName.Trim('_')
    if ($sanitizedTenantName.Length -gt 50) {
        $sanitizedTenantName = $sanitizedTenantName.Substring(0, 50)
    }
    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $generatedFilename = "EntraAnalysis_${sanitizedTenantName}_${timestamp}.xlsx"
    
    if ([string]::IsNullOrWhiteSpace($Path)) {
        # No path provided - use current directory with generated filename
        $resolvedPath = Join-Path (Get-Location) $generatedFilename
    }
    else {
        # Path provided - determine if it's a directory or file
        $absolutePath = $Path
        
        # Convert to absolute path
        if (-not [System.IO.Path]::IsPathRooted($absolutePath)) {
            $absolutePath = Join-Path (Get-Location) $absolutePath
        }
        
        # Check if it's a directory
        if ((Test-Path $absolutePath -PathType Container) -or 
            $absolutePath.EndsWith('\') -or 
            $absolutePath.EndsWith('/') -or
            (-not $absolutePath.EndsWith('.xlsx'))) {
            
            # It's a directory or looks like one - append generated filename
            if (-not (Test-Path $absolutePath -PathType Container)) {
                # Directory doesn't exist - check if parent exists
                $parentDir = Split-Path $absolutePath -Parent
                if (-not $parentDir -or -not (Test-Path $parentDir -PathType Container)) {
                    # Neither the path nor its parent exist as directories
                    # Treat as a filename without extension
                    $resolvedPath = $absolutePath + ".xlsx"
                }
                else {
                    # Parent exists, so this must be intended as a new directory
                    $resolvedPath = Join-Path $absolutePath $generatedFilename
                }
            }
            else {
                # It's an existing directory
                $resolvedPath = Join-Path $absolutePath $generatedFilename
            }
        }
        else {
            # It has .xlsx extension - treat as filename
            $resolvedPath = $absolutePath
        }
    }
    
    return $resolvedPath
}



#region Main Execution

function Main {
    <#
    .SYNOPSIS
        Main execution flow
    #>
    
    Write-Log "=== M365 Entra Hunter Started ===" -Level INFO
    Write-Log "Version: 1.0.0" -Level INFO
    
    try {
        # Check prerequisites
        Test-Prerequisites
        
        # Initialize configuration
        Initialize-Configuration
        
        # Determine data source and load logs
        if ($CsvPath) {
            Write-Log "Mode: CSV Analysis" -Level INFO
            $signInLogs = Import-EntraSignInLogs -Path $CsvPath
            $script:TenantInfo = Get-TenantInfoFromLogs -Logs $signInLogs
        }
        else {
            Write-Log "Mode: Microsoft Graph Download" -Level INFO
            $signInLogs = Get-EntraSignInLogsFromGraph -Days $Days
            # TenantInfo already set in Get-EntraSignInLogsFromGraph
        }
        
        # Validate that logs were loaded
        if (-not $signInLogs -or $signInLogs.Count -eq 0) {
            Write-Log "No sign-in logs were loaded. Cannot proceed with analysis." -Level ERROR
            throw "No sign-in logs available for analysis. Check date range or CSV file."
        }
        
        # Sort logs by date/time - newest first
        Write-Log "Sorting logs by date (newest first)..." -Level INFO
        $signInLogs = $signInLogs | Sort-Object { 
            try {
                if ($_.PSObject.Properties.Name -contains 'CreatedDateTime' -and $_.CreatedDateTime) {
                    [DateTime]::Parse($_.CreatedDateTime)
                }
                else {
                    [DateTime]::MinValue
                }
            }
            catch {
                [DateTime]::MinValue
            }
        } -Descending
        
        Write-Log "Loaded $($signInLogs.Count) sign-in events" -Level SUCCESS
        Write-Log "Tenant: $($script:TenantInfo.TenantName) ($($script:TenantInfo.Domain))" -Level INFO
        
        # Download audit logs if requested - CRITICAL: Use same time range as sign-in logs
        $auditLogs = @()
        if ($IncludeAuditLogs) {
            Write-Log "Downloading audit logs..." -Level INFO
            
            # Use the same Days parameter to ensure matching time ranges
            Write-Log "Using same $Days-day time range for audit logs as sign-in logs" -Level INFO
            $auditLogs = Get-EntraAuditLogsFromGraph -Days $Days
        }
        
        # Calculate statistics
        $statistics = Get-LogStatistics -Logs $signInLogs
        
        # IP intelligence enrichment
        $signInLogs = Add-IPIntelligenceToLogs -Logs $signInLogs
        
        # Run threat detection
        $detections = Invoke-ThreatDetection -SignInLogs $signInLogs
        
        # Ensure detections is never null
        if (-not $detections) {
            $detections = @()
        }
        
        # Preserve raw sign-in logs BEFORE any modifications for integrity
        $rawSignInLogs = $signInLogs | ForEach-Object { $_.PSObject.Copy() }
        
        # Add detection flags to logs
        $signInLogs = Add-DetectionFlags -Logs $signInLogs -Detections $detections
        
        # Resolve output path using helper function
        $OutputPath = Resolve-OutputPath -Path $OutputPath -TenantName $script:TenantInfo.TenantName
        Write-Log "Resolved output path: $OutputPath" -Level INFO
        
        # Validate output path
        try {
            # Ensure OutputPath is a file path, not a directory
            if (Test-Path $OutputPath -PathType Container) {
                throw "Output path is a directory. Please specify a filename: $OutputPath"
            }
            
            # Get the directory where the file will be saved
            $outputDir = Split-Path $OutputPath -Parent
            
            # If no parent directory (e.g., just a filename), use current directory
            if ([string]::IsNullOrEmpty($outputDir)) {
                $outputDir = Get-Location
                $OutputPath = Join-Path $outputDir (Split-Path $OutputPath -Leaf)
            }
            
            # Create directory if it doesn't exist
            if (-not (Test-Path $outputDir -PathType Container)) {
                Write-Log "Creating output directory: $outputDir" -Level INFO
                New-Item -Path $outputDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
            }
            
            # Test write permissions by creating a temp file
            $testFile = Join-Path $outputDir "test_$(Get-Random).tmp"
            try {
                [System.IO.File]::WriteAllText($testFile, "test")
                Remove-Item $testFile -Force -ErrorAction SilentlyContinue
                Write-Log "Write permission confirmed for: $outputDir" -Level INFO
            }
            catch {
                throw "No write permission to output directory: $outputDir. Please check folder permissions."
            }
        }
        catch {
            Write-Log "Output path validation failed: $_" -Level ERROR
            throw "Cannot write to output path: $OutputPath. $_"
        }
        
        Write-Log "Output path validated: $OutputPath" -Level INFO
        
        # Generate Excel report with raw logs
        Export-EntraReport -SignInLogs $signInLogs -RawSignInLogs $rawSignInLogs -AuditLogs $auditLogs -Statistics $statistics -TenantInfo $script:TenantInfo -Detections $detections -OutputPath $OutputPath
        
        # Generate HTML report if requested
        if ($GenerateHTML) {
            $htmlPath = $OutputPath -replace '\.xlsx$', '.html'
            Export-HTMLReport -Statistics $statistics -TenantInfo $script:TenantInfo -Detections $detections -OutputPath $htmlPath
        }
        
        Write-Log "=== Analysis Complete ===" -Level SUCCESS
        Write-Log "Report saved to: $OutputPath" -Level SUCCESS
        
        # Display summary
        Write-Host "`n=================================================" -ForegroundColor Cyan
        Write-Host "           M365 ENTRA HUNTER SUMMARY" -ForegroundColor Cyan
        Write-Host "=================================================" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  Tenant: " -NoNewline -ForegroundColor Gray
        Write-Host "$($script:TenantInfo.TenantName)" -ForegroundColor White
        Write-Host "  Domain: " -NoNewline -ForegroundColor Gray
        Write-Host "$($script:TenantInfo.Domain)" -ForegroundColor White
        Write-Host ""
        Write-Host "  Events Analyzed: " -NoNewline -ForegroundColor Gray
        Write-Host "$($statistics.TotalEvents)" -ForegroundColor Cyan
        Write-Host "  Unique Users: " -NoNewline -ForegroundColor Gray
        Write-Host "$($statistics.UniqueUsers)" -ForegroundColor Cyan
        Write-Host "  Unique IPs: " -NoNewline -ForegroundColor Gray
        Write-Host "$($statistics.UniqueIPs)" -ForegroundColor Cyan
        Write-Host "  Unique Apps: " -NoNewline -ForegroundColor Gray
        Write-Host "$($statistics.UniqueApplications)" -ForegroundColor Cyan
        Write-Host ""
        if ($detections.Count -gt 0) {
            Write-Host "  Detections Found: " -NoNewline -ForegroundColor Gray
            Write-Host "$($detections.Count)" -ForegroundColor Red
            Write-Host ""
        }
        Write-Host "  Report Location:" -ForegroundColor Gray
        Write-Host "  $OutputPath" -ForegroundColor Green
        Write-Host ""
        Write-Host "=================================================" -ForegroundColor Cyan
        Write-Host "`n"
        
        # Open report if not running in non-interactive mode
        if ($PSVersionTable.Platform -ne 'Unix' -and -not $env:TERM) {
            try {
                Invoke-Item $OutputPath
            }
            catch {
                Write-Log "Could not auto-open report. Please open manually: $OutputPath" -Level WARNING
            }
        }
        
        # Disconnect from Graph if connected
        if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) {
            Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        }
    }
    catch {
        Write-Log "Fatal error: $_" -Level ERROR
        Write-Log "Stack trace: $($_.ScriptStackTrace)" -Level ERROR
        
        # Disconnect from Graph on error
        if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) {
            Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        }
        
        throw
    }
}

# Execute main function
Main

#endregion