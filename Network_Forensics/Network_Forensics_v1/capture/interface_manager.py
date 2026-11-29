
"""
Windows Network Interface Manager
Network Forensics and Automated Incident Investigation
"""

from scapy.arch.windows import get_windows_if_list
from scapy.all import get_if_list


class InterfaceManager:

    @staticmethod
    def get_interfaces():

        interfaces = []

        try:
            windows_interfaces = get_windows_if_list()
            scapy_interfaces = get_if_list()

            available_capture_names = {
                name.lower(): name
                for name in scapy_interfaces
            }

            for adapter in windows_interfaces:

                name = adapter.get("name", "")
                description = adapter.get("description", "")
                guid = adapter.get("guid", "")
                mac = adapter.get("mac", "")

                # Ignore Windows filter-driver interfaces
                ignored_keywords = [
                    "-npcap packet driver",
                    "-wfp",
                    "-filter driver",
                    "-qos packet scheduler",
                    "kernel debugger"
                ]

                if any(
                    keyword in name.lower()
                    for keyword in ignored_keywords
                ):
                    continue

                # Build the Npcap capture interface name
                if name.lower() == "loopback pseudo-interface 1":
                    capture_name = r"\Device\NPF_Loopback"
                else:
                    if not guid:
                        continue

                    capture_name = (
                        r"\Device\NPF_" + guid
                    )

                # Confirm that Npcap recognizes this interface
                actual_capture_name = available_capture_names.get(
                    capture_name.lower()
                )

                if actual_capture_name is None:
                    continue

                # Get IPv4 address
                ip_address = None

                for ip in adapter.get("ips", []):

                    if "." in ip and not ip.startswith("169.254."):
                        ip_address = ip
                        break

                # Include adapter information
                interfaces.append({
                    "name": actual_capture_name,
                    "display_name": name,
                    "description": description,
                    "ip": ip_address,
                    "mac": mac,
                    "guid": guid,
                    "index": adapter.get("index")
                })

            return interfaces

        except Exception as error:

            print("Interface detection error:", error)

            return []

    @staticmethod
    def get_interface_names():

        return [
            interface["name"]
            for interface in InterfaceManager.get_interfaces()
        ]

    @staticmethod
    def validate_interface(interface_name):

        available_interfaces = InterfaceManager.get_interfaces()

        for interface in available_interfaces:

            if interface_name in (
                interface["name"],
                interface["display_name"]
            ):
                return True

        return False
