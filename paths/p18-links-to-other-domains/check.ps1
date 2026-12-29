# Shows trusts and accounts with an old identity. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

'--- Trusts ---'
Get-ADTrust -Filter * -Properties * |
    Format-Table @('Name', 'Direction', 'ForestTransitive', 'SIDFilteringQuarantined', 'SelectiveAuthentication', 'TGTDelegation', 'whenCreated') -AutoSize

'--- Accounts and groups with SID History ---'
Get-ADObject -LDAPFilter '(sIDHistory=*)' -Properties @('sIDHistory', 'sAMAccountName') |
    Format-Table @('sAMAccountName', 'ObjectClass', 'sIDHistory') -AutoSize -Wrap

'--- On each SQL server, ask the database administrator to run ---'
'SELECT name, data_source, is_rpc_out_enabled FROM sys.servers WHERE is_linked = 1;'
"SELECT name, value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell';"
