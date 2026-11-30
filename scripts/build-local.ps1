param([ValidateSet('test','build','package','verify','all')][string]$Action='all')
$ErrorActionPreference='Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'Нужен Python 3' }
python scripts/build-local.py $Action
if ($LASTEXITCODE -ne 0) { throw 'Локальная сборка завершилась ошибкой' }
