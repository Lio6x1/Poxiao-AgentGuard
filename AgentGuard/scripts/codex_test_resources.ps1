# User authorised independent synthetic test resources and a random test password.
# No old credentials are read, no existing resource is changed or removed.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$taskRound = 'codex-20261016'
$taskContainer = 'agentguard-codex-pg-20261016'
$taskVolume = 'agentguard-codex-pgdata-20261016'
$taskNetwork = 'agentguard-codex-dbnet-20261016'
$taskImage = 'sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a'
$taskPrivate = Join-Path $taskRoot '.agentguard-private\codex-20261016'
$taskDockerConfig = Join-Path $taskRoot '.tmp\codex-startup-empty-docker-config'
$taskEvidence = Join-Path $taskRoot 'docs\v5\evidence\codex-startup-20261016'
$taskCredentialFile = Join-Path $taskPrivate 'postgres-bootstrap.env'
$taskCipherFile = Join-Path $taskPrivate 'test-postgres.dpapi'
$taskManifestFile = Join-Path $taskEvidence 'real-resources.json'
$taskNonce = [Guid]::NewGuid().ToString('N')
$taskCid = $null

function Invoke-TaskDocker {
    param([string[]]$Arguments, [switch]$MayFail)
    $taskResult = & docker --config $taskDockerConfig @Arguments 2>&1
    $taskExit = $LASTEXITCODE
    if ($taskExit -ne 0 -and -not $MayFail) {
        # Docker arguments never contain credentials; omit external error bodies.
        throw "Docker operation failed with exit $taskExit"
    }
    return [PSCustomObject]@{exit_code=$taskExit; output=($taskResult | Out-String).Trim()}
}

function Set-TaskPrivateAcl {
    param([string]$Path, [switch]$Directory)
    $taskSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    if ($Directory) {
        $taskAcl = [Security.AccessControl.DirectorySecurity]::new()
        $taskRule = [Security.AccessControl.FileSystemAccessRule]::new($taskSid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    } else {
        $taskAcl = [Security.AccessControl.FileSecurity]::new()
        $taskRule = [Security.AccessControl.FileSystemAccessRule]::new($taskSid,'FullControl','Allow')
    }
    $taskAcl.SetOwner($taskSid)
    $taskAcl.SetAccessRuleProtection($true,$false)
    $taskAcl.AddAccessRule($taskRule)
    Set-Acl -LiteralPath $Path -AclObject $taskAcl
}

$taskRecord = [ordered]@{
    schema_version='agentguard-owned-test-resources-v1'; round=$taskRound
    authorisation='user requested default self-configuration for project tests on 2026-10-16'
    status='NOT_RUN'; image=$taskImage; container_name=$taskContainer
    container_id=$null; volume=$taskVolume; network=$taskNetwork; owner_nonce=$taskNonce
    database='agentguard_codex_test'; user='agcodex'; host='127.0.0.1'; port=55433
    schema='public'; password_source='new random password, current-user DPAPI'
    credential_file='excluded private DPAPI file; no secret in this record'
    limits=@{memory_bytes=536870912;memory_swap_bytes=536870912;cpus=1;pids=128;shm_bytes=134217728}
    allowed_tables=@('store','store_vectors','store_migrations','vector_migrations','checkpoints','checkpoint_blobs','checkpoint_writes','checkpoint_migrations')
    old_resources_touched=$false; paid_api_requests=0; operations=@()
}

try {
    foreach ($taskPath in @($taskPrivate,$taskManifestFile)) {
        if (Test-Path -LiteralPath $taskPath) { throw 'Owned resource path already exists; refusing overwrite' }
    }
    foreach ($taskCheck in @(
        @('container','inspect','--format','{{.Id}}',$taskContainer),
        @('volume','inspect','--format','{{.Name}}',$taskVolume),
        @('network','inspect','--format','{{.Id}}',$taskNetwork))) {
        $taskResult = Invoke-TaskDocker -Arguments $taskCheck -MayFail
        if ($taskResult.exit_code -eq 0) { throw 'Resource name already exists; refusing reuse or deletion' }
    }
    $taskImageProof = Invoke-TaskDocker -Arguments @('image','inspect','--format','{{.Id}}',$taskImage)
    if ($taskImageProof.output -ne $taskImage) { throw 'Pinned image identity mismatch' }
    $taskListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('127.0.0.1'),55433)
    try { $taskListener.Start() } finally { $taskListener.Stop() }
    New-Item -ItemType Directory -Path $taskPrivate | Out-Null
    Set-TaskPrivateAcl -Path $taskPrivate -Directory
    $taskRandom = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Fill($taskRandom)
    $taskPassword = [Convert]::ToBase64String($taskRandom).Replace('+','-').Replace('/','_').TrimEnd('=')
    Add-Type -AssemblyName System.Security
    $taskPasswordBytes = [Text.Encoding]::UTF8.GetBytes($taskPassword)
    $taskCipher = [Security.Cryptography.ProtectedData]::Protect($taskPasswordBytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllBytes($taskCipherFile,$taskCipher)
    Set-TaskPrivateAcl -Path $taskCipherFile
    # Restricted parent ACL exists before any credential byte is written.
    $taskStream = [IO.File]::Open($taskCredentialFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        # CreateNew inherits only the already-protected parent's current-user
        # ACL. Do not reopen a FileShare.None stream to change its DACL.
        $taskPayload = [Text.Encoding]::UTF8.GetBytes("POSTGRES_USER=agcodex`nPOSTGRES_DB=agentguard_codex_test`nPOSTGRES_PASSWORD=$taskPassword`n")
        $taskStream.Write($taskPayload,0,$taskPayload.Length)
    } finally { $taskStream.Dispose() }
    $taskResult = Invoke-TaskDocker -Arguments @('network','create','--internal','--subnet','10.78.17.0/28','--label',"agentguard.core.round=$taskRound",'--label',"agentguard.core.owner_nonce=$taskNonce",$taskNetwork)
    $taskRecord.operations += @{operation='create owned DB network';exit_code=$taskResult.exit_code}
    $taskResult = Invoke-TaskDocker -Arguments @('volume','create','--label',"agentguard.core.round=$taskRound",'--label',"agentguard.core.owner_nonce=$taskNonce",$taskVolume)
    $taskRecord.operations += @{operation='create owned DB volume';exit_code=$taskResult.exit_code}
    $taskRun = @('run','-d','--pull','never','--name',$taskContainer,
        '--label',"agentguard.core.round=$taskRound",'--label',"agentguard.core.owner_nonce=$taskNonce",
        '--network',$taskNetwork,'-p','127.0.0.1:55433:5432',
        '--mount',"type=volume,source=$taskVolume,target=/var/lib/postgresql/data",
        '--memory','512m','--memory-swap','512m','--cpus','1','--pids-limit','128',
        '--shm-size','128m','--restart','no','--security-opt','no-new-privileges:true',
        '--env-file',$taskCredentialFile,$taskImage,
        'postgres','-c','shared_buffers=128MB','-c','max_connections=20',
        '-c','work_mem=4MB','-c','maintenance_work_mem=32MB','-c','max_parallel_workers=1')
    $taskResult = Invoke-TaskDocker -Arguments $taskRun
    $taskCid = $taskResult.output
    if ($taskCid -notmatch '^[0-9a-f]{64}$') { throw 'Docker returned no complete CID' }
    $taskRecord.container_id=$taskCid
    $taskRecord.operations += @{operation='start new owned PG container';exit_code=$taskResult.exit_code}
    $taskReady=$false
    for ($taskAttempt=0; $taskAttempt -lt 30; $taskAttempt++) {
        $taskResult=Invoke-TaskDocker -Arguments @('exec',$taskCid,'pg_isready','-U','agcodex','-d','agentguard_codex_test') -MayFail
        if($taskResult.exit_code -eq 0) { $taskReady=$true; break }
        Start-Sleep -Seconds 1
    }
    if(-not $taskReady) { throw 'Owned PostgreSQL readiness deadline expired' }
    $taskProof=Invoke-TaskDocker -Arguments @('inspect','--format','{{.Id}} {{.Image}} {{json .Config.Labels}} {{json .HostConfig.PortBindings}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}}',$taskCid)
    $taskRecord.identity_readback=$taskProof.output
    $taskRecord.status='PREPARED_NOT_ACCEPTED'
} catch {
    $taskRecord.status='BLOCKED'
    $taskRecord.failure_type=$_.Exception.GetType().Name
} finally {
    if(Test-Path -LiteralPath $taskCredentialFile) { Remove-Item -LiteralPath $taskCredentialFile }
    $taskPassword=$null; $taskPayload=$null; $taskPasswordBytes=$null; $taskRandom=$null
    $taskRecord | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $taskManifestFile -Encoding utf8NoBOM
    # Only public identities and state leave this process.
    [PSCustomObject]@{status=$taskRecord.status;container_id=$taskCid;port=55433;database=$taskRecord.database;credential_temp_removed=(-not (Test-Path -LiteralPath $taskCredentialFile))} | ConvertTo-Json
}
if($taskRecord.status -ne 'PREPARED_NOT_ACCEPTED') { exit 2 }
