import logging
import queue
import threading
import calendar
import struct
from bloodhound.ad.utils import ADUtils, AceResolver
from bloodhound.ad.structures import LDAP_SID
from bloodhound.enumeration.acls import parse_binary_acl
from bloodhound.enumeration.outputworker import OutputWorker


class CertServicesEnumerator(object):
    def __init__(self, addomain, addc, collect):
        self.addomain = addomain
        self.addc = addc
        self.collect = collect
        self.aceresolver = AceResolver(addomain, addomain.objectresolver)

    def _get_contained_by(self, dn):
        if not dn:
            return None
        parts = dn.split(',', 1)
        if len(parts) < 2:
            return None
        parent_dn = parts[1]
        resolved = self.addomain.get_dn_from_cache_or_ldap(parent_dn)
        if resolved:
            return resolved
        return None

    @staticmethod
    def _get_common_props(entry):
        props = {}
        props['description'] = ADUtils.get_entry_property(entry, 'description', '')
        whencreated = ADUtils.get_entry_property(entry, 'whencreated', default=0)
        if not isinstance(whencreated, int):
            whencreated = calendar.timegm(whencreated.timetuple())
        props['whencreated'] = whencreated
        return props

    @staticmethod
    def _convert_pki_period(raw_bytes):
        if not raw_bytes or len(raw_bytes) == 0:
            return 'Unknown'
        try:
            if isinstance(raw_bytes, list):
                raw_bytes = raw_bytes[0] if raw_bytes else b''
            if isinstance(raw_bytes, str):
                return raw_bytes
            reversed_bytes = raw_bytes[::-1]
            hex_str = reversed_bytes.hex()
            value = int(hex_str, 16) * -0.0000001

            if value % 31536000 == 0 and value / 31536000 >= 1:
                years = int(value / 31536000)
                return '1 year' if years == 1 else '%d years' % years
            if value % 2592000 == 0 and value / 2592000 >= 1:
                months = int(value / 2592000)
                return '1 month' if months == 1 else '%d months' % months
            if value % 604800 == 0 and value / 604800 >= 1:
                weeks = int(value / 604800)
                return '1 week' if weeks == 1 else '%d weeks' % weeks
            if value % 86400 == 0 and value / 86400 >= 1:
                days = int(value / 86400)
                return '1 day' if days == 1 else '%d days' % days
            if value % 3600 == 0 and value / 3600 >= 1:
                hours = int(value / 3600)
                return '1 hour' if hours == 1 else '%d hours' % hours
            return ''
        except Exception:
            return 'Unknown'

    def enumerate_certservices(self, timestamp="", fileNamePrefix=""):
        acl = 'acl' in self.collect
        self._enumerate_root_cas(timestamp, fileNamePrefix, acl)
        self._enumerate_aiacas(timestamp, fileNamePrefix, acl)
        self._enumerate_ntauthstores(timestamp, fileNamePrefix, acl)
        self._enumerate_enterprise_cas(timestamp, fileNamePrefix, acl)
        self._enumerate_cert_templates(timestamp, fileNamePrefix, acl)
        self._enumerate_issuance_policies(timestamp, fileNamePrefix, acl)

    def _enumerate_root_cas(self, timestamp, fileNamePrefix, acl):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'rootcas.json'
        entries = self.addc.get_root_cas(acl=acl)

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'rootcas', filename))
        results_worker.daemon = True
        results_worker.start()

        for entry in entries:
            try:
                guid = entry['attributes']['objectGUID'][1:-1].upper()
            except (KeyError, TypeError):
                continue

            props = self._get_common_props(entry)
            props['name'] = '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(),
                                        self.addomain.domain.upper())
            props['domain'] = self.addomain.domain.upper()
            props['domainsid'] = self.addomain.domain_object.sid
            props['distinguishedname'] = ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            props['highvalue'] = False

            ca = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'DomainSID': self.addomain.domain_object.sid,
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            if acl:
                _, aces = parse_binary_acl(ca, 'rootca',
                                            ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                            self.addc.objecttype_guid_map)
                ca['Aces'] = self.aceresolver.resolve_aces(aces)

            result_q.put(ca)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Root CAs')

    def _enumerate_aiacas(self, timestamp, fileNamePrefix, acl):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'aiacas.json'
        entries = self.addc.get_aiacas(acl=acl)

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'aiacas', filename))
        results_worker.daemon = True
        results_worker.start()

        for entry in entries:
            try:
                guid = entry['attributes']['objectGUID'][1:-1].upper()
            except (KeyError, TypeError):
                continue

            props = self._get_common_props(entry)
            props['name'] = '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(),
                                        self.addomain.domain.upper())
            props['domain'] = self.addomain.domain.upper()
            props['domainsid'] = self.addomain.domain_object.sid
            props['distinguishedname'] = ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            props['highvalue'] = False
            cross_cert = ADUtils.get_entry_property(entry, 'crossCertificatePair', [])
            props['hascrosscertificatepair'] = len(cross_cert) > 0 if cross_cert else False

            ca = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            if acl:
                _, aces = parse_binary_acl(ca, 'aiaca',
                                            ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                            self.addc.objecttype_guid_map)
                ca['Aces'] = self.aceresolver.resolve_aces(aces)

            result_q.put(ca)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing AIA CAs')

    def _enumerate_ntauthstores(self, timestamp, fileNamePrefix, acl):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'ntauthstores.json'
        entries = self.addc.get_ntauthstores(acl=acl)

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'ntauthstores', filename))
        results_worker.daemon = True
        results_worker.start()

        for entry in entries:
            try:
                guid = entry['attributes']['objectGUID'][1:-1].upper()
            except (KeyError, TypeError):
                continue

            props = self._get_common_props(entry)
            props['name'] = '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(),
                                        self.addomain.domain.upper())
            props['domain'] = self.addomain.domain.upper()
            props['domainsid'] = self.addomain.domain_object.sid
            props['distinguishedname'] = ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            props['highvalue'] = False

            store = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'DomainSID': self.addomain.domain_object.sid,
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            if acl:
                _, aces = parse_binary_acl(store, 'ntauthstore',
                                            ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                            self.addc.objecttype_guid_map)
                store['Aces'] = self.aceresolver.resolve_aces(aces)

            result_q.put(store)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing NTAuth Stores')

    def _enumerate_enterprise_cas(self, timestamp, fileNamePrefix, acl):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'enterprisecas.json'
        entries = self.addc.get_enterprise_cas(acl=acl)

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'enterprisecas', filename))
        results_worker.daemon = True
        results_worker.start()

        for entry in entries:
            try:
                guid = entry['attributes']['objectGUID'][1:-1].upper()
            except (KeyError, TypeError):
                continue

            props = self._get_common_props(entry)
            props['name'] = '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(),
                                        self.addomain.domain.upper())
            props['domain'] = self.addomain.domain.upper()
            props['domainsid'] = self.addomain.domain_object.sid
            props['distinguishedname'] = ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            props['highvalue'] = False
            props['caname'] = ADUtils.get_entry_property(entry, 'name', '')
            props['dnshostname'] = ADUtils.get_entry_property(entry, 'dNSHostName', '')
            flags = ADUtils.get_entry_property(entry, 'flags', 0)
            try:
                props['flags'] = int(flags) if flags else 0
            except (TypeError, ValueError):
                props['flags'] = 0

            # Resolve hosting computer
            hostname = props['dnshostname']
            hosting_computer = None
            if hostname:
                try:
                    hosting_computer = self.addomain.computersidcache.get(hostname.lower())
                except KeyError:
                    pass

            # Enabled cert templates
            enabled_templates = ADUtils.get_entry_property(entry, 'certificateTemplates', [])

            ca = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'HostingComputer': hosting_computer,
                'CARegistryData': None,
                'EnabledCertTemplates': enabled_templates,
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            if acl:
                _, aces = parse_binary_acl(ca, 'enterpriseca',
                                            ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                            self.addc.objecttype_guid_map)
                ca['Aces'] = self.aceresolver.resolve_aces(aces)

            result_q.put(ca)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Enterprise CAs')

    def _enumerate_cert_templates(self, timestamp, fileNamePrefix, acl):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'certtemplates.json'
        entries = self.addc.get_cert_templates(acl=acl)

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'certtemplates', filename))
        results_worker.daemon = True
        results_worker.start()

        for entry in entries:
            try:
                guid = entry['attributes']['objectGUID'][1:-1].upper()
            except (KeyError, TypeError):
                continue

            props = self._get_common_props(entry)
            props['name'] = '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(),
                                        self.addomain.domain.upper())
            props['domain'] = self.addomain.domain.upper()
            props['domainsid'] = self.addomain.domain_object.sid
            props['distinguishedname'] = ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            props['highvalue'] = False
            props['displayname'] = ADUtils.get_entry_property(entry, 'displayName', '')
            props['oid'] = ADUtils.get_entry_property(entry, 'msPKI-Cert-Template-OID', '')

            props['validityperiod'] = self._convert_pki_period(
                ADUtils.get_entry_property(entry, 'pKIExpirationPeriod', raw=True))
            props['renewalperiod'] = self._convert_pki_period(
                ADUtils.get_entry_property(entry, 'pKIOverlapPeriod', raw=True))

            schema_version = ADUtils.get_entry_property(entry, 'msPKI-Template-Schema-Version', 0)
            try:
                schema_version = int(schema_version) if schema_version else 0
            except (TypeError, ValueError):
                schema_version = 0
            props['schemaversion'] = schema_version

            enrollment_flag = ADUtils.get_entry_property(entry, 'msPKI-Enrollment-Flag', 0)
            try:
                enrollment_flag = int(enrollment_flag) if enrollment_flag else 0
            except (TypeError, ValueError):
                enrollment_flag = 0
            props['enrollmentflag'] = enrollment_flag
            props['requiresmanagerapproval'] = enrollment_flag & 0x00000002 == 0x00000002
            props['nosecurityextension'] = enrollment_flag & 0x00080000 == 0x00080000

            name_flag = ADUtils.get_entry_property(entry, 'msPKI-Certificate-Name-Flag', 0)
            try:
                name_flag = int(name_flag) if name_flag else 0
            except (TypeError, ValueError):
                name_flag = 0
            props['certificatenameflag'] = name_flag
            props['enrolleesuppliessubject'] = name_flag & 0x00000001 == 0x00000001
            props['subjectaltrequireupn'] = name_flag & 0x02000000 == 0x02000000
            props['subjectaltrequiredns'] = name_flag & 0x08000000 == 0x08000000
            props['subjectaltrequiredomaindns'] = name_flag & 0x00400000 == 0x00400000
            props['subjectaltrequireemail'] = name_flag & 0x04000000 == 0x04000000
            props['subjectaltrequirespn'] = name_flag & 0x00800000 == 0x00800000
            props['subjectrequireemail'] = name_flag & 0x10000000 == 0x10000000

            ekus = ADUtils.get_entry_property(entry, 'pKIExtendedKeyUsage', [])
            props['ekus'] = ekus if ekus else []
            cert_app_policy = ADUtils.get_entry_property(entry, 'msPKI-Certificate-Application-Policy', [])
            props['certificateapplicationpolicy'] = cert_app_policy if cert_app_policy else []

            ra_policies = ADUtils.get_entry_property(entry, 'msPKI-RA-Policies', [])
            props['issuancepolicies'] = ra_policies if ra_policies else []

            num_sig = ADUtils.get_entry_property(entry, 'msPKI-RA-Policies', 0)
            # authorizedsignatures comes from a different attribute
            # In SharpHound this is from "mspki-ra-signature" but let's default
            props['authorizedsignatures'] = 0

            # effectiveekus
            if schema_version == 1 and len(props['ekus']) > 0:
                effective_ekus = props['ekus']
            else:
                effective_ekus = props['certificateapplicationpolicy']
            props['effectiveekus'] = effective_ekus

            # Authentication OIDs
            auth_oids = [
                '1.3.6.1.5.5.7.3.2',   # Client Authentication
                '1.3.6.1.5.2.3.4',      # PKINIT Client Authentication
                '1.3.6.1.4.1.311.20.2.2', # Smart Card Logon
                '2.5.29.37.0',           # Any Purpose
            ]
            props['authenticationenabled'] = (
                any(eku in auth_oids for eku in effective_ekus) or len(effective_ekus) == 0
            )

            template = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            if acl:
                _, aces = parse_binary_acl(template, 'certtemplate',
                                            ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                            self.addc.objecttype_guid_map)
                template['Aces'] = self.aceresolver.resolve_aces(aces)

            result_q.put(template)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Cert Templates')

    def _enumerate_issuance_policies(self, timestamp, fileNamePrefix, acl):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'issuancepolicies.json'
        entries = self.addc.get_issuance_policies(acl=acl)

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'issuancepolicies', filename))
        results_worker.daemon = True
        results_worker.start()

        for entry in entries:
            try:
                guid = entry['attributes']['objectGUID'][1:-1].upper()
            except (KeyError, TypeError):
                continue

            props = self._get_common_props(entry)
            props['name'] = '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(),
                                        self.addomain.domain.upper())
            props['domain'] = self.addomain.domain.upper()
            props['domainsid'] = self.addomain.domain_object.sid
            props['distinguishedname'] = ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            props['highvalue'] = False
            props['displayname'] = ADUtils.get_entry_property(entry, 'displayName', '')
            props['certtemplateoid'] = ADUtils.get_entry_property(entry, 'msPKI-Cert-Template-OID', '')

            # OID Group Link
            group_link_dn = ADUtils.get_entry_property(entry, 'msDS-OIDToGroupLink', '')
            group_link = {}
            if group_link_dn:
                resolved = self.addomain.get_dn_from_cache_or_ldap(group_link_dn)
                if resolved:
                    group_link = resolved
            props['oidgrouplink'] = group_link.get('ObjectIdentifier', '')

            policy = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'GroupLink': group_link,
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            if acl:
                _, aces = parse_binary_acl(policy, 'issuancepolicy',
                                            ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True),
                                            self.addc.objecttype_guid_map)
                policy['Aces'] = self.aceresolver.resolve_aces(aces)

            result_q.put(policy)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Issuance Policies')
