# ConnectionVPN - respaldo y recuperación de la VPS (una sola) desde el PC (PowerShell).
#
#   .\cvpn-vps.ps1 respaldar         # baja saldos, JSON y secretos a .\respaldo\ (solo lee)
#   .\cvpn-vps.ps1 subir             # sube el código y secretos.enc (cifrado) a GitHub
#   .\cvpn-vps.ps1 restaurar <IP>    # devuelve los saldos a una VPS instalada con el curl
#   .\cvpn-vps.ps1 reinstalar <IP>   # instala todo desde el PC, saldos incluidos
#
# La carpeta respaldo\ tiene SECRETOS: no la compartas ni la subas a GitHub.
# Si la VPS es nueva te pedirá la contraseña de root.
param(
    [Parameter(Mandatory = $true)][ValidateSet('respaldar', 'subir', 'restaurar', 'reinstalar')][string]$Accion,
    [string]$IP
)
$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
$resp = Join-Path $base 'respaldo'
# La VPS se localiza por su dominio (nube gris), pero se conecta por IP: SSH recuerda la clave
# de cada equipo y por dominio se negaría a conectar tras cambiar de VPS.
$DOMINIO = 'fgst6qrtdw7y098712576221w67twedrwfgsw21672drtwscsgyuwfsdvd.albervpn.uk'
$SSHOPT = @('-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=15')
$D = '/opt/connectionvpn-tiempo'

# El banner de la VPS sale por stderr: con 'Continue' se ve, pero no corta el script.
function Invoke-Remoto([string]$destino, [string]$cmd) {
    $ErrorActionPreference = 'Continue'
    $salida = ssh @SSHOPT "root@$destino" $cmd
    if ($LASTEXITCODE -ne 0) { throw "Falló en ${destino} (mira los mensajes de arriba)" }
    ($salida | ForEach-Object { "$_" }) -join "`n"
}
function Copy-Remoto([string[]]$origen, [string]$destino) {
    $ErrorActionPreference = 'Continue'
    scp @SSHOPT -q -r @origen $destino
    if ($LASTEXITCODE -ne 0) { throw "No se pudo copiar a/desde $destino" }
}

if ($Accion -eq 'respaldar') {
    $VPS = (Resolve-DnsName $DOMINIO -Type A | Select-Object -First 1).IPAddress
    $sello = Get-Date -Format 'yyyyMMdd-HHmmss'
    $hist = "$resp\historial\$sello"
    New-Item -ItemType Directory -Force $hist, "$resp\datos", "$resp\cf-origin" | Out-Null
    Write-Host '>> Datos'
    foreach ($f in 'store.json', 'registros.json', 'bloqueos.json', 'config.json') {
        if ((Invoke-Remoto $VPS "test -f $D/$f && echo si || echo no") -notmatch 'si') { Write-Host "   (no hay $f)"; continue }
        Copy-Remoto "root@${VPS}:$D/$f" "$hist\$f"
        [void]([IO.File]::ReadAllText("$hist\$f") | ConvertFrom-Json)   # a medias o dañado: se para aquí
        Write-Host "   $f"
    }
    if (-not (Test-Path "$hist\store.json")) { throw 'La VPS no tiene store.json: no se cambia el respaldo anterior' }
    Copy-Item "$hist\*" "$resp\datos\" -Force
    Write-Host '>> Secretos y certificado de Cloudflare'
    $sync = Invoke-Remoto $VPS "systemctl show cvpn-tiempo -p Environment | tr ' ' '\n' | sed -n 's/^\(Environment=\)\?SYNC_SECRET=//p' | tail -1"
    $pub = Invoke-Remoto $VPS "sed -n 's/^Environment=PUBLISH_KEYS=//p' /etc/systemd/system/cvpn-tiempo.service.d/publish.conf"
    $tks = Invoke-Remoto $VPS "sed -n 's/^GH_TOKEN_SALDOS=//p' /etc/cvpn-copia.env"
    if (-not $sync -or -not $pub -or -not $tks) { throw 'No se pudieron leer SYNC_SECRET / PUBLISH_KEYS / GH_TOKEN_SALDOS' }
    [IO.File]::WriteAllText("$resp\secretos.env", "SYNC_SECRET=$($sync.Trim())`nPUBLISH_KEYS=$($pub.Trim())`nGH_TOKEN_SALDOS=$($tks.Trim())`n")   # LF y sin BOM: lo lee bash
    foreach ($f in 'origin.pem', 'origin.key') { Copy-Remoto "root@${VPS}:/etc/caddy/cf-origin/$f" "$resp\cf-origin\$f" }
    Write-Host ">> Respaldo listo en $resp"
    Write-Host '   Guarda también una copia de esa carpeta fuera del PC (USB, nube privada).'
    return
}

# ---- subir a GitHub (repo público Albertovpn/cvpn-servidor) ----
# Token y clave de respaldo en una carpeta cloudflare\ (gh-token.txt, clave-respaldo.txt).
# Solo se sube código sin secretos; los secretos van CIFRADOS en secretos.enc. Los saldos los sube la VPS a otro repositorio (copia-saldos.js).
if ($Accion -eq 'subir') {
    $cf = @((Join-Path $base '..\cloudflare'), (Join-Path $base '..\..\cloudflare'),
        "$env:USERPROFILE\Downloads\Telegram Desktop\ConnectionVPN\ConnectionVPN\cloudflare") |
        Where-Object { Test-Path "$_\gh-token.txt" } | Select-Object -First 1
    if (-not $cf) { throw 'No encuentro cloudflare\gh-token.txt' }
    $tok = [IO.File]::ReadAllText("$cf\gh-token.txt").Trim()
    $h = @{ Authorization = "Bearer $tok"; Accept = 'application/vnd.github+json'; 'User-Agent' = 'cvpn-script' }
    $api = 'https://api.github.com/repos/Albertovpn/cvpn-servidor/contents'
    function Send-Archivo([string]$nombre, [byte[]]$bytes) {
        $sha = $null
        try { $sha = (Invoke-RestMethod "$api/$nombre" -Headers $h).sha } catch {}   # 404 = archivo nuevo
        $b = @{ message = "Actualiza $nombre"; content = [Convert]::ToBase64String($bytes) }
        if ($sha) { $b.sha = $sha }
        Invoke-RestMethod "$api/$nombre" -Method Put -Headers $h -Body ($b | ConvertTo-Json) -ContentType 'application/json' | Out-Null
        Write-Host "   subido $nombre"
    }
    Write-Host '>> Subiendo a GitHub'
    foreach ($f in 'server.js', 'copia-saldos.js', 'package.json', 'reinstalar.sh', 'cvpn-gen', 'instalar-vps-nueva.sh', 'cvpn-vps.ps1', 'README.md') {
        Send-Archivo $f ([IO.File]::ReadAllBytes("$base\$f"))
    }
    if (-not (Test-Path "$cf\clave-respaldo.txt")) { Write-Host '   (sin clave-respaldo.txt: no se sube secretos.enc)'; return }
    $clave = [IO.File]::ReadAllText("$cf\clave-respaldo.txt").Trim()
    # El usuario eligió una clave corta asumiendo el riesgo (secretos.enc es público).
    if ($clave.Length -lt 20) { Write-Host '   AVISO: clave de respaldo corta; secretos.enc es público y se puede atacar sin límite.' -ForegroundColor Yellow }
    # tar.gz de secretos.env + cf-origin, cifrado como "openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -a".
    $tgz = Join-Path $env:TEMP 'cvpn-sec.tgz'
    tar -czf $tgz -C $resp secretos.env cf-origin
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo empaquetar respaldo\' }
    $datos = [IO.File]::ReadAllBytes($tgz)
    [IO.File]::WriteAllBytes($tgz, (New-Object byte[] $datos.Length))   # no dejar los secretos en claro en TEMP
    $sal = New-Object byte[] 8; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($sal)
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($clave, $sal, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $kiv = $kdf.GetBytes(48)
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $kiv[0..31]; $aes.IV = $kiv[32..47]
    $cif = $aes.CreateEncryptor().TransformFinalBlock($datos, 0, $datos.Length)
    $sal_ = [Text.Encoding]::ASCII.GetBytes('Salted__') + $sal + $cif
    $b64 = [Convert]::ToBase64String($sal_) -replace '(.{64})', "`$1`n"      # openssl -a: líneas de 64
    Send-Archivo 'secretos.enc' ([Text.Encoding]::ASCII.GetBytes($b64.TrimEnd() + "`n"))
    return
}

# ---- restaurar / reinstalar ----
# La IP se exige: sin ella se tocaría por error la VPS que está funcionando.
if (-not $IP) { throw "Indica la IP: .\cvpn-vps.ps1 $Accion <IP>" }
if (-not (Test-Path "$resp\datos\store.json")) { throw 'Falta respaldo\datos: haz antes .\cvpn-vps.ps1 respaldar' }
$R = '/root/cvpn-instalar'
[void](Invoke-Remoto $IP "umask 077; mkdir -p $R/respaldo")

if ($Accion -eq 'restaurar') {
    Copy-Remoto "$resp\datos" "root@${IP}:$R/respaldo/"
    Invoke-Remoto $IP "cd $R && bash reinstalar.sh saldos"
    return
}

Copy-Remoto @("$base\server.js", "$base\copia-saldos.js", "$base\package.json", "$base\cvpn-gen", "$base\reinstalar.sh") "root@${IP}:$R/"
Copy-Remoto @("$resp\secretos.env", "$resp\cf-origin", "$resp\datos") "root@${IP}:$R/respaldo/"
Write-Host '>> Instalando...'
Invoke-Remoto $IP "cd $R && sed -i 's/\r`$//' reinstalar.sh cvpn-gen respaldo/secretos.env && bash reinstalar.sh"

# Clave SSH del PC, para no volver a escribir la contraseña.
$k = "$env:USERPROFILE\.ssh\id_ed25519"
if (Test-Path "$k.pub") {
    $pubk = [IO.File]::ReadAllText("$k.pub").Trim()
    [void](Invoke-Remoto $IP "mkdir -p ~/.ssh && chmod 700 ~/.ssh && (grep -qF '$pubk' ~/.ssh/authorized_keys 2>/dev/null || echo '$pubk' >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys")
}
Write-Host ">> Hecho. OJO: $R/respaldo en la VPS contiene los SECRETOS (no se borra solo)."
