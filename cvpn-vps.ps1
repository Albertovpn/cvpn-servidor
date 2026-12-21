# ConnectionVPN - respaldo y reinstalación de las VPS desde el PC (PowerShell).
#
#   .\cvpn-vps.ps1 respaldar                      # baja datos y secretos a .\respaldo\
#   .\cvpn-vps.ps1 reinstalar principal [IP]      # reinstala la VPS principal (102)
#   .\cvpn-vps.ps1 reinstalar respaldo  [IP]      # reinstala la VPS de respaldo (149)
#   .\cvpn-vps.ps1 subir                          # sube el código (y secretos.enc) a GitHub
#
# Haz "respaldar" de vez en cuando (y siempre antes de reinstalar una VPS que aún
# funciona). La carpeta respaldo\ tiene SECRETOS: no la compartas ni la subas a GitHub.
# Si la VPS es nueva te pedirá la contraseña de root (y luego instala tu clave SSH).
param(
    [Parameter(Mandatory = $true)][ValidateSet('respaldar', 'reinstalar', 'subir')][string]$Accion,
    [ValidateSet('principal', 'respaldo')][string]$Rol,
    [string]$IP
)
$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
$resp = Join-Path $base 'respaldo'
# Por subdominio (nube gris): si cambias una VPS, basta con apuntarlo en Cloudflare.
$IPS = @{ principal = 'fgst6qrtdw7y098712576221w67twedrwfgsw21672drtwscsgyuwfsdvd.albervpn.uk'
          respaldo  = 'gdgwdydghgvxvxywdghsvygsvshbxygsvsxhgygdd.albervpn.uk' }
$SSHOPT = @('-o', 'StrictHostKeyChecking=accept-new')
$D = '/opt/connectionvpn-tiempo'

# La 149 muestra su banner al conectar (por stderr). Se deja verlo, pero sin que
# PowerShell lo trate como un error que corte el script.
function Get-Remoto([string]$ip, [string]$cmd) {
    $ErrorActionPreference = 'Continue'
    $salida = ssh @SSHOPT -o ConnectTimeout=15 "root@$ip" $cmd 2>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.ErrorRecord]) { Write-Host $_.ToString() -ForegroundColor DarkGray } else { $_ }
    }
    ($salida | ForEach-Object { "$_" }) -join "`n"
}

if ($Accion -eq 'respaldar') {
    New-Item -ItemType Directory -Force "$resp\principal", "$resp\respaldo", "$resp\cf-origin" | Out-Null
    foreach ($r in 'principal', 'respaldo') {
        $ip = $IPS[$r]
        Write-Host ">> Datos de la VPS $r ($ip)"
        foreach ($f in 'store.json', 'config.json', 'config.prev.json', 'bloqueos.json') {
            $existe = Get-Remoto $ip "test -f $D/$f && echo si"
            if ($existe -match 'si') { scp @SSHOPT -q "root@${ip}:$D/$f" "$resp\$r\$f"; Write-Host "   $f" }
        }
    }
    $p = $IPS.principal
    Write-Host '>> Secretos y certificado de Cloudflare (de la principal)'
    $sync = Get-Remoto $p "systemctl show cvpn-tiempo -p Environment | tr ' ' '\n' | sed -n 's/^SYNC_SECRET=//p'"
    $app = Get-Remoto $p "sed -n 's/^Environment=APP_KEY=//p' /etc/systemd/system/cvpn-tiempo.service.d/appkey.conf"
    $pub = Get-Remoto $p "sed -n 's/^Environment=PUBLISH_KEYS=//p' /etc/systemd/system/cvpn-tiempo.service.d/publish.conf 2>/dev/null"
    if (-not $sync -or -not $app) { throw 'No se pudieron leer SYNC_SECRET / APP_KEY de la principal' }
    $env = "SYNC_SECRET=$($sync.Trim())`nAPP_KEY=$($app.Trim())`nPUBLISH_KEYS=$($pub.Trim())`n"
    [IO.File]::WriteAllText("$resp\secretos.env", $env)          # LF y sin BOM: lo lee bash
    scp @SSHOPT -q "root@${p}:/etc/caddy/cf-origin/origin.pem" "$resp\cf-origin\origin.pem"
    scp @SSHOPT -q "root@${p}:/etc/caddy/cf-origin/origin.key" "$resp\cf-origin\origin.key"
    Write-Host ">> Respaldo listo en $resp ($(Get-Date -Format 'dd-MM-yyyy HH:mm'))"
    Write-Host '   Guarda también una copia de esa carpeta fuera del PC (USB, nube privada).'
    return
}

# ---- subir a GitHub (repo público Albertovpn/cvpn-servidor) ----
# Token y clave de respaldo en ConnectionVPN\cloudflare\ (gh-token.txt, clave-respaldo.txt).
# Solo se sube código sin secretos; los secretos van CIFRADOS en secretos.enc.
if ($Accion -eq 'subir') {
    $cf = (Resolve-Path (Join-Path $base '..\..\cloudflare')).Path
    $tok = (Get-Content "$cf\gh-token.txt" -Raw).Trim()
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
    Write-Host '>> Subiendo código a GitHub'
    foreach ($f in 'server.js', 'package.json', 'reinstalar.sh', 'cvpn-gen', 'instalar-vps-nueva.sh', 'cvpn-vps.ps1', 'README.md') {
        Send-Archivo $f ([IO.File]::ReadAllBytes("$base\$f"))
    }
    if (-not (Test-Path "$cf\clave-respaldo.txt")) { Write-Host '   (sin clave-respaldo.txt: no se sube secretos.enc)'; return }
    $clave = (Get-Content "$cf\clave-respaldo.txt" -Raw).Trim()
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

# ---- reinstalar ----
if (-not $Rol) { throw 'Indica el rol: .\cvpn-vps.ps1 reinstalar principal|respaldo [IP]' }
if (-not $IP) { $IP = $IPS[$Rol] }
if (-not (Test-Path "$resp\secretos.env")) { throw 'Falta respaldo\secretos.env: haz antes .\cvpn-vps.ps1 respaldar' }

# Desde aquí el banner de la VPS (stderr) se muestra pero no corta el script.
$ErrorActionPreference = 'Continue'

Write-Host ">> Subiendo archivos a root@${IP}:/root/cvpn-reinstalar (si es nueva, te pedirá la contraseña de root)"
# No se borra nada: la carpeta se crea si falta y los archivos se sobrescriben.
ssh -o StrictHostKeyChecking=accept-new "root@$IP" 'mkdir -p /root/cvpn-reinstalar'
scp -q -r "$base\server.js" "$base\package.json" "$base\cvpn-gen" "$base\reinstalar.sh" $resp "root@${IP}:/root/cvpn-reinstalar/"
if ($LASTEXITCODE -ne 0) { throw 'No se pudieron subir los archivos' }
Write-Host ">> Instalando ($Rol)..."
ssh "root@$IP" "cd /root/cvpn-reinstalar && sed -i 's/\r$//' reinstalar.sh cvpn-gen respaldo/secretos.env && bash reinstalar.sh $Rol"
if ($LASTEXITCODE -ne 0) { throw "La instalación falló en $IP (mira los mensajes de arriba)" }

# Clave SSH del PC, para no volver a escribir la contraseña.
$k = "$env:USERPROFILE\.ssh\id_ed25519"
if (-not (Test-Path $k)) { ssh-keygen -t ed25519 -N '""' -f $k -C cvpn-pc -q }
$pubk = (Get-Content "$k.pub" -Raw).Trim()
ssh "root@$IP" "mkdir -p ~/.ssh && chmod 700 ~/.ssh && (grep -qF '$pubk' ~/.ssh/authorized_keys 2>/dev/null || echo '$pubk' >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys"
Write-Host ">> Hecho."
Write-Host "   OJO: /root/cvpn-reinstalar/respaldo en la VPS contiene los SECRETOS (no se borra solo)."
Write-Host "   Si la IP cambió: actualiza los registros A en Cloudflare y las IPs de reinstalar.sh y de la app."
