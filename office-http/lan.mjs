import { BlockList, isIPv4 } from "node:net";

export const lan = new BlockList();
lan.addSubnet("10.0.0.0", 8);
lan.addSubnet("172.16.0.0", 12);
lan.addSubnet("192.168.0.0", 16);

export function officeOrigin(host, port = 18787) {
  if (!isIPv4(host) || !lan.check(host)) throw new Error("Specify an RFC1918 IPv4 address");
  if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 8787) {
    throw new Error("Use a separate test port (1024–65535, excluding 8787)");
  }
  return "http://" + host + ":" + port;
}
