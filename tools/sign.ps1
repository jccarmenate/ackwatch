# Signs what is going to be published. Ackwatch only updates itself with what this key signed.
#   pwsh tools/sign.ps1 ackwatch-0.3.6-windows-x64.zip   leaves the .sig next to it
#   pwsh tools/sign.ps1 -Backup key.p8                         keeps a copy of the key, with a password
#   pwsh tools/sign.ps1 -Restore key.p8                        brings it to another computer
#   pwsh tools/sign.ps1 -New                                   only if there is none
# The key stays in Windows, in the account that made it: never in the repository, nor in GitHub, where
# whoever got into the account would find it.
#Requires -Version 7
[CmdletBinding(DefaultParameterSetName = 'Sign')]
param(
    [Parameter(ParameterSetName = 'Sign', Mandatory, Position = 0)][string]$Zip,
    [Parameter(ParameterSetName = 'Backup', Mandatory)][string]$Backup,
    [Parameter(ParameterSetName = 'Restore', Mandatory)][string]$Restore,
    [Parameter(ParameterSetName = 'New', Mandatory)][switch]$New
)
$ErrorActionPreference = 'Stop'
$name = 'Net Controller releases' # the key was made before the program changed its name
$there = [Security.Cryptography.CngKey]::Exists($name)

function Resolve-Full([string]$path) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path) }

# What `KEY` has in crates/controller-win/src/update.rs.
function Show-Public($signer) {
    $point = $signer.ExportParameters($false).Q
    'public key: ' + [Convert]::ToHexString($point.X + $point.Y).ToLower()
}

function Save-Key($signer) {
    $all = $signer.ExportParameters($true)
    # What Windows calls BCRYPT_ECCPRIVATE_BLOB: its mark, the length of each part and the parts.
    $blob = [BitConverter]::GetBytes(0x32534345) + [BitConverter]::GetBytes(32) + $all.Q.X + $all.Q.Y + $all.D
    $options = [Security.Cryptography.CngKeyCreationParameters]::new()
    $options.ExportPolicy = 'AllowExport, AllowPlaintextExport' # to be able to keep a copy
    $options.Parameters.Add([Security.Cryptography.CngProperty]::new('ECCPRIVATEBLOB', [byte[]]$blob, 'None'))
    [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, $name, $options)
}

if ($New -or $Restore) {
    if ($there) { throw "there is already a key called '$name': it is not replaced" }
    $fresh = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    if ($Restore) {
        $password = Read-Host 'Password of the copy' -MaskInput
        $read = 0
        $fresh.ImportEncryptedPkcs8PrivateKey($password, [IO.File]::ReadAllBytes((Resolve-Full $Restore)), [ref]$read)
    }
    Show-Public ([Security.Cryptography.ECDsaCng]::new((Save-Key $fresh)))
    return
}

if (-not $there) { throw "the key '$name' is not in this Windows account: bring it with -Restore" }
$signer = [Security.Cryptography.ECDsaCng]::new([Security.Cryptography.CngKey]::Open($name))

if ($Backup) {
    $file = Resolve-Full $Backup
    if (Test-Path -LiteralPath $file) { throw "$file already exists" }
    $password = Read-Host 'A password for the copy' -MaskInput
    if ($password.Length -lt 12) { throw 'at least 12 characters: whoever has the copy can try without end' }
    if ($password -cne (Read-Host 'Again' -MaskInput)) { throw 'they are not the same' }
    $how = [Security.Cryptography.PbeParameters]::new('Aes256Cbc', 'SHA256', 600000)
    [IO.File]::WriteAllBytes($file, $signer.ExportEncryptedPkcs8PrivateKey($password, $how))
    "copied to $file"
    return
}

$file = Resolve-Full $Zip
if ((Split-Path $file -Leaf) -notmatch '^ackwatch-(\d+\.\d+\.\d+)-windows-x64\.zip$') { throw 'that is not the file of a version' }
# With its number: an old one cannot be passed off as new.
$said = [Text.Encoding]::ASCII.GetBytes("Ackwatch $($Matches[1])`n") + [IO.File]::ReadAllBytes($file)
[IO.File]::WriteAllBytes("$file.sig", $signer.SignData($said, 'SHA256'))
"signed as version $($Matches[1])"
Show-Public $signer
