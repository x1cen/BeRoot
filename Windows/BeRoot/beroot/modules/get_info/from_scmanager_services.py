# -*- coding: utf-8 -*-
from ctypes.wintypes import *
import ctypes

from ..checks.path_manipulation_checks import get_path_info
from ..objects.service import Service
from ..objects.winstructures import SERVICE_START, SERVICE_STOP, SERVICE_CHANGE_CONFIG, SERVICE_QUERY_CONFIG, \
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, QUERY_SERVICE_CONFIG, \
    OpenService, CloseServiceHandle, OpenSCManager, QueryServiceConfig, EnumServicesStatus, \
    ERROR_INSUFFICIENT_BUFFER, LPQUERY_SERVICE_CONFIG, to_unicode


class GetServices(object):

    def get_services(self, services_loaded):
        """
        Generate the list of services
        """
        try:
            scm = OpenSCManager(None, None, SC_MANAGER_ENUMERATE_SERVICE)
        except Exception:
            scm = None

        if not scm:
            return services_loaded

        try:
            services_list = EnumServicesStatus(scm)
        except Exception:
            services_list = []

        for i in services_list:
            try:
                hservice = OpenService(scm, i.ServiceName, SERVICE_QUERY_CONFIG)
                if not hservice:
                    continue

                bytes_needed = DWORD()
                lpServicesArray = None

                QueryServiceConfig(hservice, 0, 0, ctypes.byref(bytes_needed))
                while ctypes.GetLastError() == ERROR_INSUFFICIENT_BUFFER:
                    if bytes_needed.value < ctypes.sizeof(QUERY_SERVICE_CONFIG):
                        break
                    services_buffer = ctypes.create_string_buffer(bytes_needed.value)
                    success = QueryServiceConfig(hservice, ctypes.byref(services_buffer), bytes_needed.value, ctypes.byref(bytes_needed))
                    lpServicesArray = ctypes.cast(ctypes.cast(ctypes.pointer(services_buffer), ctypes.c_void_p), LPQUERY_SERVICE_CONFIG)
                    if success:
                        break

                CloseServiceHandle(hservice)

                if not lpServicesArray:
                    continue

                short_name = to_unicode(i.ServiceName)
                full_path = to_unicode(lpServicesArray.contents.lpBinaryPathName)

                sv = self.check_if_service_already_loaded(short_name, full_path, services_loaded)
                if sv:
                    sv.permissions = self.get_service_permissions(sv)

                if not sv:
                    sk = Service()
                    sk.name = short_name
                    sk.display_name = to_unicode(i.DisplayName)
                    sk.full_path = full_path
                    sk.paths = get_path_info(full_path)
                    sk.permissions = self.get_service_permissions(sk)
                    services_loaded.append(sk)
            except Exception:
                continue

        try:
            CloseServiceHandle(scm)
        except Exception:
            pass

        return services_loaded

    def check_if_service_already_loaded(self, name, full_path, services_loaded):
        """
        Check if the service has already been loaded from registry
        """
        for service in services_loaded:
            if getattr(service, 'full_path', None) == full_path and getattr(service, 'name', None) == name:
                return service
        return False

    def get_service_permissions(self, s):
        """
        Check service permission of a service (if it can be started, stopped or modified)
        """
        try:
            hnd = OpenSCManager(None, None, SC_MANAGER_CONNECT)
        except Exception:
            hnd = None

        if not hnd:
            return {'start': False, 'stop': False, 'change_config': False}

        try:
            start = self.service_start(hnd, s)
            stop = self.service_stop(hnd, s)
            change_config = self.change_sercice_configuration(hnd, s)
        finally:
            try:
                CloseServiceHandle(hnd)
            except Exception:
                pass

        return {'start': start, 'stop': stop, 'change_config': change_config}

    def service_start(self, hnd, s):
        """
        Check if a service can be started
        """
        if not hnd or not s or not getattr(s, 'name', None):
            return False
        try:
            sv = OpenService(hnd, s.name, SERVICE_START)
            if sv:
                CloseServiceHandle(sv)
                return True
        except Exception:
            pass

        return False

    def service_stop(self, hnd, s):
        """
        Check if a service can be stopped
        """
        if not hnd or not s or not getattr(s, 'name', None):
            return False
        try:
            sv = OpenService(hnd, s.name, SERVICE_STOP)
            if sv:
                CloseServiceHandle(sv)
                return True
        except Exception:
            pass

        return False

    def change_sercice_configuration(self, hnd, s):
        """
        Check if the configuration of a service can be changed
        """
        if not hnd or not s or not getattr(s, 'name', None):
            return False
        try:
            sv = OpenService(hnd, s.name, SERVICE_CHANGE_CONFIG)
            if sv:
                CloseServiceHandle(sv)
                return True
        except Exception:
            pass

        return False
