$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) {
  py -m pip install -r requirements.txt
  py run.py
} else {
  python -m pip install -r requirements.txt
  python run.py
}
