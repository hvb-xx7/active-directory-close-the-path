# Searches SYSVOL for passwords. Read only. It shows where they are, never what they are.
Import-Module ActiveDirectory -ErrorAction Stop
$domain = (Get-ADDomain).DNSRoot
$root = "\\$domain\SYSVOL\$domain"

# 1. Old Group Policy passwords
Get-ChildItem $root -Recurse -File -Filter '*.xml' -ErrorAction SilentlyContinue |
    Select-String -Pattern 'cpassword="[^"]+"' |
    Select-Object @(@{ n = 'Type'; e = { 'Group Policy password' } }, 'Path', 'LineNumber')

# 2. Scripts that seem to contain a password. Expect some false results.
Get-ChildItem $root -Recurse -File -Include @('*.ps1', '*.bat', '*.cmd', '*.vbs', '*.kix') -ErrorAction SilentlyContinue |
    Select-String -Pattern @('password\s*=', 'pwd\s*=', 'net use .+ /user:', 'ConvertTo-SecureString .+-AsPlainText') |
    Select-Object @(@{ n = 'Type'; e = { 'Script to review' } }, 'Path', 'LineNumber')
