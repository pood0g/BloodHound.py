import logging
import queue
import threading
import calendar
import re
from bloodhound.ad.utils import ADUtils, AceResolver
from bloodhound.enumeration.acls import parse_binary_acl
from bloodhound.enumeration.outputworker import OutputWorker


class SiteEnumerator(object):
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
    def _remove_dn_prefix(dn):
        parts = dn.split(',', 1)
        return parts[1] if len(parts) > 1 else dn

    def enumerate_sites(self, timestamp="", fileNamePrefix=""):
        self._enumerate_sites(timestamp, fileNamePrefix)
        self._enumerate_site_servers(timestamp, fileNamePrefix)
        self._enumerate_site_subnets(timestamp, fileNamePrefix)

    def _enumerate_sites(self, timestamp, fileNamePrefix):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'sites.json'
        entries = self.addc.get_sites()
        acl = 'acl' in self.collect

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'sites', filename))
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

            site = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'ChildObjects': [],
                'Links': [],
                'ContainedBy': self._get_contained_by(ADUtils.get_entry_property(entry, 'distinguishedName')),
            }

            # GP Links for sites
            for gplink_dn, option in ADUtils.parse_gplink_string(ADUtils.get_entry_property(entry, 'gPLink', '')):
                if option == 0 or option == 2:
                    link = dict()
                    link['IsEnforced'] = option == 2
                    try:
                        resolved = self.addomain.get_dn_from_cache_or_ldap(gplink_dn.upper())
                        if resolved:
                            link['GUID'] = resolved['ObjectIdentifier']
                            site['Links'].append(link)
                    except TypeError:
                        logging.warning('Could not resolve GPO link to %s', gplink_dn)

            result_q.put(site)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Sites')

    def _enumerate_site_servers(self, timestamp, fileNamePrefix):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'siteservers.json'
        entries = self.addc.get_site_servers()

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'siteservers', filename))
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
            props['dnshostname'] = ADUtils.get_entry_property(entry, 'dNSHostName', '')
            props['serverreference'] = ADUtils.get_entry_property(entry, 'serverReference', '')

            # Resolve the containing site from DN
            # Site server DN: CN=ServerName,CN=Servers,CN=SiteName,CN=Sites,...
            dn = ADUtils.get_entry_property(entry, 'distinguishedName', '')
            containing_site = None
            if dn:
                servers_container = self._remove_dn_prefix(dn)
                site_dn = self._remove_dn_prefix(servers_container)
                resolved = self.addomain.get_dn_from_cache_or_ldap(site_dn)
                if resolved:
                    containing_site = resolved

            # Resolve referenced computer
            server_ref = ADUtils.get_entry_property(entry, 'serverReference', '')
            server_is = None
            if server_ref:
                resolved = self.addomain.get_dn_from_cache_or_ldap(server_ref)
                if resolved:
                    server_is = resolved

            server = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'ServerIs': server_is,
                'ContainedBy': containing_site,
            }

            result_q.put(server)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Site Servers')

    def _enumerate_site_subnets(self, timestamp, fileNamePrefix):
        filename = ('%s_' % fileNamePrefix if fileNamePrefix else '') + timestamp + 'sitesubnets.json'
        entries = self.addc.get_site_subnets()

        result_q = queue.Queue()
        results_worker = threading.Thread(target=OutputWorker.membership_write_worker,
                                          args=(result_q, 'sitesubnets', filename))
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
            props['siteobject'] = ADUtils.get_entry_property(entry, 'siteObject', '')

            # Resolve containing site
            site_object_dn = ADUtils.get_entry_property(entry, 'siteObject', '')
            containing_site = None
            if site_object_dn:
                resolved = self.addomain.get_dn_from_cache_or_ldap(site_object_dn)
                if resolved:
                    containing_site = resolved

            subnet = {
                'ObjectIdentifier': guid,
                'Properties': props,
                'Aces': [],
                'IsDeleted': False,
                'IsACLProtected': False,
                'ContainedBy': containing_site,
            }

            result_q.put(subnet)

        result_q.put(None)
        result_q.join()
        logging.debug('Finished writing Site Subnets')
