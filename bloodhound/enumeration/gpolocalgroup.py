import logging
import re
import io
from xml.etree import ElementTree
from bloodhound.ad.utils import ADUtils

VALID_GROUP_NAMES = {
    'administrators': 544,
    'remote desktop users': 555,
    'remote management users': 580,
    'distributed com users': 562,
}

TARGET_RIDS = {544, 555, 562, 580}

RID_REGEX = re.compile(r'S-1-5-32-(\d{3})', re.IGNORECASE)
KEY_REGEX = re.compile(r'(.+?)\s*=(.*)')
MEMBER_SECTION_REGEX = re.compile(
    r'\[Group Membership\](.*?)(?:\[|$)', re.DOTALL | re.IGNORECASE)
MEMBER_LEFT_REGEX = re.compile(
    r'(.*(?:S-1-5-32-544|S-1-5-32-555|S-1-5-32-562|S-1-5-32-580)__Members)',
    re.IGNORECASE)


class GPOLocalGroupProcessor(object):
    def __init__(self, addomain, addc):
        self.addomain = addomain
        self.addc = addc
        self.gpo_cache = {}

    def _resolve_sid(self, account, domain):
        if account.startswith('S-1-') or account.startswith('s-1-'):
            principal = self.addomain.objectresolver.resolve_sid(account)
            if principal:
                entry = ADUtils.resolve_ad_entry(principal)
                return {'ObjectIdentifier': entry['objectid'], 'ObjectType': entry['type']}
            return {'ObjectIdentifier': account, 'ObjectType': 'Base'}

        if '\\' in account:
            parts = account.split('\\', 1)
            user = parts[1]
        else:
            user = account

        results = self.addomain.objectresolver.resolve_samname(user)
        if results and len(results) > 0:
            entry = ADUtils.resolve_ad_entry(results[0])
            if entry['objectid']:
                return {'ObjectIdentifier': entry['objectid'], 'ObjectType': entry['type']}
        return None

    def _read_sysvol_file(self, file_path):
        try:
            from impacket.smbconnection import SMBConnection

            match = re.match(r'\\\\([^\\]+)\\(.+)', file_path.replace('/', '\\'))
            if not match:
                return None

            server = match.group(1)
            remaining = match.group(2)
            parts = remaining.split('\\', 1)
            share = parts[0]
            path = parts[1] if len(parts) > 1 else ''

            addr = None
            try:
                addr = self.addomain.dnscache.get(server)
            except KeyError:
                try:
                    q = self.addomain.dnsresolver.query(server, 'A', tcp=self.addomain.dns_tcp)
                    for r in q:
                        addr = r.address
                        break
                except Exception:
                    pass

            if not addr:
                logging.debug('Could not resolve SYSVOL server %s', server)
                return None

            conn = SMBConnection(server, addr, sess_port=445, timeout=10)
            auth = self.addomain.auth
            if auth.tgt and auth.auth_method in ('auto', 'kerberos'):
                conn.kerberosLogin(
                    auth.username, auth.password, auth.userdomain,
                    auth.lm_hash, auth.nt_hash, auth.aeskey, auth.kdc,
                )
            else:
                conn.login(
                    auth.username, auth.password, auth.userdomain,
                    auth.lm_hash, auth.nt_hash,
                )

            fh = io.BytesIO()
            conn.getFile(share, path, fh.write)
            conn.close()
            fh.seek(0)
            return fh.read()
        except Exception as e:
            logging.debug('Could not read SYSVOL file %s: %s', file_path, e)
            return None

    def _parse_template_file(self, base_path, domain):
        template_path = base_path.rstrip('\\') + '\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf'
        content = self._read_sysvol_file(template_path)
        if not content:
            return []

        try:
            text = content.decode('utf-16-le', errors='replace')
        except Exception:
            try:
                text = content.decode('utf-8', errors='replace')
            except Exception:
                return []

        actions = []
        section_match = MEMBER_SECTION_REGEX.search(text)
        if not section_match:
            return actions

        member_text = section_match.group(1).strip()
        for line in member_text.split('\n'):
            line = line.strip().rstrip('\r')
            key_match = KEY_REGEX.match(line)
            if not key_match:
                continue

            key = key_match.group(1).strip()
            val = key_match.group(2).strip()

            left_match = MEMBER_LEFT_REGEX.match(key)
            if left_match:
                rid_match = RID_REGEX.search(left_match.group(0))
                if rid_match:
                    rid = int(rid_match.group(1))
                    if rid in TARGET_RIDS:
                        for member in val.split(','):
                            member = member.strip().strip('*')
                            if not member:
                                continue
                            resolved = self._resolve_sid(member, domain)
                            if resolved:
                                actions.append(('restricted_member', rid, 'add', resolved))

            if '__Memberof' in key or '__memberof' in key:
                account = key.split('__')[0].strip().strip('*')
                right_matches = RID_REGEX.findall(val)
                if right_matches and account:
                    resolved = self._resolve_sid(account, domain)
                    if resolved:
                        for rid_str in right_matches:
                            rid = int(rid_str)
                            if rid in TARGET_RIDS:
                                actions.append(('restricted_memberof', rid, 'add', resolved))

        return actions

    def _parse_xml_file(self, base_path, domain):
        xml_path = base_path.rstrip('\\') + '\\MACHINE\\Preferences\\Groups\\Groups.xml'
        content = self._read_sysvol_file(xml_path)
        if not content:
            return []

        actions = []
        try:
            root = ElementTree.fromstring(content)
        except Exception as e:
            logging.debug('Could not parse Groups.xml: %s', e)
            return actions

        for group in root.iter('Group'):
            if group.get('disabled') == '1':
                continue

            props = group.find('Properties')
            if props is None:
                continue

            action = props.get('action', '')
            if action.upper() != 'U':
                continue

            group_sid = (props.get('groupSid') or '').strip()
            group_name = (props.get('groupName') or '').strip()

            target_rid = None
            if group_sid:
                rid_match = RID_REGEX.search(group_sid)
                if rid_match:
                    rid = int(rid_match.group(1))
                    if rid in TARGET_RIDS:
                        target_rid = rid

            if target_rid is None and group_name:
                target_rid = VALID_GROUP_NAMES.get(group_name.lower())

            if target_rid is None:
                continue

            if props.get('deleteAllUsers') == '1':
                actions.append(('localgroup', target_rid, 'delete_users', None))
            if props.get('deleteAllGroups') == '1':
                actions.append(('localgroup', target_rid, 'delete_groups', None))

            members_elem = props.find('Members')
            if members_elem is None:
                continue
            for member in members_elem.iter('Member'):
                member_action = 'add' if (member.get('action') or '').upper() == 'ADD' else 'delete'
                member_sid = (member.get('sid') or '').strip()
                member_name = (member.get('name') or '').strip()

                if member_sid:
                    resolved = self._resolve_sid(member_sid, domain)
                    if resolved:
                        actions.append(('localgroup', target_rid, member_action, resolved))
                elif member_name:
                    resolved = self._resolve_sid(member_name, domain)
                    if resolved:
                        actions.append(('localgroup', target_rid, member_action, resolved))

        return actions

    def _get_gpo_actions(self, gpo_dn, domain):
        cache_key = gpo_dn.lower()
        if cache_key in self.gpo_cache:
            return self.gpo_cache[cache_key]

        gpo_entry = self.addc.ldap_get_single(
            gpo_dn,
            attributes=['gPCFileSysPath', 'flags']
        )
        if not gpo_entry:
            self.gpo_cache[cache_key] = []
            return []

        file_path = ADUtils.get_entry_property(gpo_entry, 'gPCFileSysPath', '')
        flags = ADUtils.get_entry_property(gpo_entry, 'flags', 0)
        try:
            flags = int(flags)
        except (ValueError, TypeError):
            flags = 0

        if not file_path or flags in (2, 3):
            self.gpo_cache[cache_key] = []
            return []

        actions = []
        actions.extend(self._parse_xml_file(file_path, domain))
        actions.extend(self._parse_template_file(file_path, domain))
        self.gpo_cache[cache_key] = actions
        return actions

    def process_gpo_local_groups(self, gplink_string, dn, domain):
        if not gplink_string:
            return None

        affected_computers = []
        try:
            entries = self.addc.search(
                '(&(objectCategory=computer)(!(objectClass=msDS-ManagedServiceAccount)))',
                attributes=['objectSid'],
                search_base=dn,
                generator=True
            )
            for entry in entries:
                sid = ADUtils.get_entry_property(entry, 'objectSid')
                if sid:
                    affected_computers.append({
                        'ObjectIdentifier': sid,
                        'ObjectType': 'Computer'
                    })
        except Exception as e:
            logging.debug('Could not get affected computers for %s: %s', dn, e)

        if not affected_computers:
            return None

        unenforced = []
        enforced = []
        for gplink_dn, option in ADUtils.parse_gplink_string(gplink_string):
            if option == 0:
                unenforced.append(gplink_dn)
            elif option == 2:
                enforced.append(gplink_dn)

        ordered_links = unenforced + enforced

        data = {
            544: {'restricted_member': [], 'restricted_memberof': [], 'localgroup': []},
            555: {'restricted_member': [], 'restricted_memberof': [], 'localgroup': []},
            562: {'restricted_member': [], 'restricted_memberof': [], 'localgroup': []},
            580: {'restricted_member': [], 'restricted_memberof': [], 'localgroup': []},
        }

        for link_dn in ordered_links:
            gpo_domain = ADUtils.ldap2domain(link_dn)
            actions = self._get_gpo_actions(link_dn, gpo_domain)

            for action_type, rid, operation, principal in actions:
                if action_type == 'restricted_member':
                    data[rid]['restricted_member'].append(principal)
                elif action_type == 'restricted_memberof':
                    data[rid]['restricted_memberof'].append(principal)
                elif action_type == 'localgroup':
                    if operation == 'add' and principal:
                        data[rid]['localgroup'].append(principal)
                    elif operation == 'delete' and principal:
                        data[rid]['localgroup'] = [
                            p for p in data[rid]['localgroup']
                            if p['ObjectIdentifier'] != principal['ObjectIdentifier']
                        ]
                    elif operation == 'delete_users':
                        data[rid]['localgroup'] = [
                            p for p in data[rid]['localgroup']
                            if p['ObjectType'] != 'User'
                        ]
                    elif operation == 'delete_groups':
                        data[rid]['localgroup'] = [
                            p for p in data[rid]['localgroup']
                            if p['ObjectType'] != 'Group'
                        ]

        result = {
            'AffectedComputers': affected_computers,
            'LocalAdmins': [],
            'RemoteDesktopUsers': [],
            'DcomUsers': [],
            'PSRemoteUsers': [],
        }

        rid_to_key = {
            544: 'LocalAdmins',
            555: 'RemoteDesktopUsers',
            562: 'DcomUsers',
            580: 'PSRemoteUsers',
        }

        for rid, key in rid_to_key.items():
            rm = data[rid]['restricted_member']
            rmo = data[rid]['restricted_memberof']
            lg = data[rid]['localgroup']

            final = list(rmo)
            final.extend(rm if rm else lg)

            seen = set()
            deduped = []
            for p in final:
                oid = p['ObjectIdentifier']
                if oid not in seen:
                    seen.add(oid)
                    deduped.append(p)

            result[key] = deduped

        return result
