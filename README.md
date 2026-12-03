# BloodHound.py
![Python 3 compatible](https://img.shields.io/badge/python-3.x-blue.svg)
![PyPI version](https://img.shields.io/pypi/v/bloodhound.svg)
![License: MIT](https://img.shields.io/pypi/l/bloodhound.svg)

BloodHound.py is a Python based ingestor for [BloodHound](https://github.com/BloodHoundAD/BloodHound), based on [Impacket](https://github.com/CoreSecurity/impacket/).

The code in this branch is **only compatible with BloodHound CE**.

> **⚠️ WARNING: This branch is completely untested against a live environment. Use at your own risk.** 100% of the code changes in this branch were written by Claude (Anthropic) at the direction of pood0g — no human-written code was involved. The code has been written to match SharpHound CE's behavior but has not been validated in production. Expect bugs, missing edge cases, and potential data quality issues. If you encounter problems, please open an issue.

## What's new in this branch

This branch (`bloodhound-ce-claude`) brings BloodHound.py to near-full parity with SharpHound CE. The following features have been added:

### New collection methods
- **CertServices** — Full ADCS/PKI enumeration: Root CAs, AIA CAs, NTAuth Stores, Enterprise CAs, Certificate Templates, and Issuance Policies
- **Site** — AD Sites, Site Servers, and Site Subnets
- **SMBInfo** — SMB signing detection on remote hosts
- **WebClientService** — WebClient (WebDAV) service detection
- **LdapServices** — LDAP/LDAPS availability probing on remote hosts
- **DCRegistry** — Reads `CertificateMappingMethods`, `StrongCertificateBindingEnforcement`, and `VulnerableChannelAllowList` registry values from Domain Controllers via remote registry
- **UserRights** — LSA policy enumeration of `SeRemoteInteractiveLogonRight` on remote hosts
- **GPOLocalGroup** — Parses GPO SYSVOL files (`GptTmpl.inf` restricted groups and `Groups.xml` group preferences) to determine local group membership changes for Administrators, Remote Desktop Users, DCOM Users, and PS Remote Users
- **SPNTargets** — MSSQLSvc SPN target collection for SQL Admin edges

### New output fields and properties
- **ContainedBy** — Reverse container edges on all object types (users, computers, groups, GPOs, OUs, containers, cert objects, sites)
- **ACL metadata** — `doesanyacegrantownerrights`, `doesanyinheritedacegrantownerrights`, `adminsdholderprotected` (SD hash comparison), and `InheritanceHashes` (SHA256 of inherited ACE bytes) on domains, OUs, and containers
- **ForestRootIdentifier** — Forest root domain SID on domain objects
- **objectclass / objectguid** — Added to all object types
- **aadobjectid** — `msDS-AzureADObjectId` on users and groups
- Expanded user properties: UAC flags, `supportedencryptiontypes`, `sfupassword`, `profilepath`
- Expanded computer properties: `email`, `admincount`, `DumpSMSAPassword`, `HasSIDHistory`
- Expanded group properties: `groupscope`, `sidhistory`
- Expanded domain properties: `dsheuristics`, `netbios`, human-readable password policy durations

### Cross-domain enumeration
- **`--searchforest`** (`-s`) — Enumerate all domains in the AD forest (queries the Partitions container for all crossRef objects)
- **`--recursedomains`** — Recursively follow domain trusts to discover and enumerate all trusted domains

### Stealth mode
- **`--stealth`** — Avoids connecting to member hosts. Removes LocalAdmin, RDP, DCOM, PSRemote, LoggedOn, DCRegistry, SMBInfo, WebClientService, LdapServices, UserRights and replaces local group collection with GPOLocalGroup (infers membership from SYSVOL GPO files instead)

### Resume support
- Use `--resume` to resume an interrupted computer enumeration from where it left off

## Installation

### BloodHound CE (this branch)
Install from this branch:
```bash
git clone -b bloodhound-ce-claude https://github.com/pood0g/BloodHound.py
cd BloodHound.py
pip install .
```

Or install into a virtual environment (recommended):
```bash
git clone -b bloodhound-ce-claude https://github.com/pood0g/BloodHound.py
cd BloodHound.py
python3 -m venv venv
source venv/bin/activate
pip install .
```

Or using pipx directly from git:
```bash
pipx install git+https://github.com/pood0g/BloodHound.py@bloodhound-ce-claude
```

The installation will add a command line tool `bloodhound-ce-python` to your PATH.

### Dependencies
- Python 3.7+
- impacket >= 0.9.17
- ldap3 >= 2.5
- ldap3-ad-auth >= 0.1.0
- dnspython
- pyasn1 >= 0.4
- pycryptodome

### BloodHound Legacy
For BloodHound Legacy (non-CE), use the `master` branch:
```bash
pip install bloodhound
```

## Usage
To use the ingestor, at a minimum you will need credentials of the domain you're logging in to. Credentials can be specified as username + password, NT hash or AES keys, or a Kerberos TGT in a ccache file.
You will need to specify the `-u` option with a username of this domain (or `username@domain` for a user in a trusted domain). If you have your DNS set up properly and the AD domain is in your DNS search list, then BloodHound.py will automatically detect the domain for you. If not, you have to specify it manually with the `-d` option.

By default BloodHound.py will query LDAP and the individual computers of the domain to enumerate users, computers, groups, trusts, sessions and local admins.
If you want to restrict collection, specify the `--collectionmethod` parameter, which supports the following options (similar to SharpHound):
- *Default* - Performs all collection methods below except LoggedOn and Experimental
- *Group* - Performs group membership collection
- *LocalAdmin* - Performs local admin collection
- *RDP* - Performs Remote Desktop Users collection
- *DCOM* - Performs Distributed COM Users collection
- *Container* - Performs container collection (GPO/Organizational Units/Default containers) including ContainedBy edges
- *PSRemote* - Performs Remote Management (PS Remoting) Users collection
- *DCOnly* - Runs all collection methods that can be queried from the DC only, no connection to member hosts/servers needed. This is equal to Group,Acl,Trusts,ObjectProps,Container,CertServices,Site
- *Session* - Performs session collection
- *Acl* - Performs ACL collection (including Owner Rights, AdminSDHolder protection, and InheritanceHashes)
- *Trusts* - Performs domain trust enumeration
- *LoggedOn* - Performs privileged Session enumeration (requires local admin on the target)
- *ObjectProps* - Performs Object Properties collection for properties such as LastLogon or PwdLastSet
- *SPNTargets* - Collects MSSQLSvc SPN targets for SQL Admin edges
- *CertServices* - Enumerates ADCS certificate authorities, templates, and policies
- *Site* - Enumerates AD Sites, Site Servers, and Subnets
- *SMBInfo* - Checks SMB signing configuration on remote hosts
- *WebClientService* - Detects WebClient (WebDAV) service on remote hosts
- *LdapServices* - Probes LDAP/LDAPS availability on remote hosts
- *DCRegistry* - Reads certificate mapping and channel binding registry values from DCs
- *UserRights* - Enumerates user rights assignments (SeRemoteInteractiveLogonRight) via LSA
- *GPOLocalGroup* - Parses GPO files from SYSVOL for local group membership changes
- *All* - Runs all methods above, except LoggedOn
- *Experimental* - Connects to individual hosts to enumerate services and scheduled tasks that may have stored credentials

Multiple collectionmethods should be separated by a comma, for example: `-c Group,LocalAdmin`

To resume an interrupted computer enumeration, use the `--resume` flag. This will skip computers that were already successfully enumerated in a previous run.

You can override some of the automatic detection options, such as the hostname of the primary Domain Controller if you want to use a different Domain Controller with `-dc`, or specify your own Global Catalog with `-gc`.

## Docker usage
1. Build container
```docker build -t bloodhound .```
2. Run container
```docker run -v ${PWD}:/bloodhound-data -it bloodhound```
After that you can run `bloodhound-ce-python` inside the container, all data will be stored in the path from where you start the container.

## Credits
BloodHound.py was originally written by Dirk-jan Mollema, Edwin van Vliet and Matthijs Gielen from [Fox-IT (NCC Group)](https://fox-it.com/). BloodHound.py is currently maintained by Dirk-jan Mollema from [Outsider Security](https://outsidersecurity.nl). The implementation and data model is based on the original tool from [SpecterOps](https://specterops.io). Many thanks to everyone who contributed by testing, submitting issues and pull requests over the years.

The SharpHound CE parity work in this branch was written by Claude (Anthropic) at the direction of pood0g.
