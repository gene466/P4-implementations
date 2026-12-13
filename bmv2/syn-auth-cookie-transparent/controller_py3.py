# controller_py3.py

import nnpy
import struct
import ipaddress

from p4utils.utils.helper import load_topo
from p4utils.utils.sswitch_thrift_API import SimpleSwitchThriftAPI


class DigestController:

    def __init__(self, sw_name):
        self.sw_name = sw_name
        self.topo = load_topo("topology.json")
        self.thrift_port = self.topo.get_thrift_port(sw_name)
        self.controller = SimpleSwitchThriftAPI(self.thrift_port)
        self.installed_clients = set()
        self.installed_flows = {}

    def recv_msg_digest(self, msg):
        topic, device_id, ctx_id, list_id, buffer_id, num = (
            struct.unpack("<iQiiQi", msg[:32])
        )

        offset = 21
        msg = msg[32:]

        if len(msg) < offset * num:
            raise ValueError("short BMv2 digest payload")

        for _ in range(num):
            msg_type, arg1, arg2, arg3, arg4, client_ip = (
                struct.unpack("!BIIIII", msg[:offset])
            )

            if msg_type == 0:
                print("----------------------------------------")
                print("Debug: action executed successfully!")
                print("Message:", msg_type, "data:", arg1,
                      "extra:", arg2)
                print("----------------------------------------")

            elif msg_type == 2:
                entries = (
                    (arg1, arg2),
                    (arg3, arg4)
                )
                collision = (arg1 == arg3 and arg2 != arg4) or any(
                    hash_value in self.installed_flows and
                    self.installed_flows[hash_value] != diff
                    for hash_value, diff in entries
                )
                if collision:
                    print("Connection hash collision; client not whitelisted:",
                          str(ipaddress.IPv4Address(client_ip)), flush=True)
                    msg = msg[offset:]
                    continue

                for hash_value, diff in entries:
                    previous = self.installed_flows.get(hash_value)
                    if previous is None:
                        self.controller.table_add(
                            "connections",
                            "saveDifferenceValue",
                            [str(hash_value)],
                            [str(diff)]
                        )
                        self.installed_flows[hash_value] = diff
                        print("connection added with Hash:",
                              hash_value, "diff:", diff, flush=True)

                # Only admit new direct connections after both translation
                # entries for this validated connection have been installed.
                client = str(ipaddress.IPv4Address(client_ip))
                if client not in self.installed_clients:
                    self.controller.table_add("whitelist", "NoAction", [client])
                    self.installed_clients.add(client)
                    print("Whitelisted:", client, flush=True)

            else:
                print("Unknown message type:", msg_type)

            msg = msg[offset:]

        self.controller.client.bm_learning_ack_buffer(
            ctx_id, list_id, buffer_id
        )

    def run_digest_loop(self):
        sub = nnpy.Socket(nnpy.AF_SP, nnpy.SUB)

        notifications_socket = (
            self.controller.client
            .bm_mgmt_get_info()
            .notifications_socket
        )

        print("Connecting to notification sub:",
              notifications_socket)

        sub.connect(notifications_socket)

        sub.setsockopt(
            nnpy.SUB,
            nnpy.SUB_SUBSCRIBE,
            b""
        )

        try:
            while True:
                msg = sub.recv()
                self.recv_msg_digest(msg)
        except KeyboardInterrupt:
            print("\nController stopped.")
        finally:
            sub.close()


def main():
    DigestController("s1").run_digest_loop()


if __name__ == "__main__":
    main()
