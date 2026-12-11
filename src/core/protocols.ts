export interface ProtocolOption {
  value: string;
  label: string;
}

export const IPV4_PROTOCOLS: ProtocolOption[] = [
  { value: '1', label: '1 - ICMP' },
  { value: '2', label: '2 - IGMP' },
  { value: '6', label: '6 - TCP' },
  { value: '17', label: '17 - UDP' },
  { value: '47', label: '47 - GRE' },
  { value: '50', label: '50 - ESP' },
  { value: '51', label: '51 - AH' },
  { value: '58', label: '58 - ICMPv6' },
  { value: '89', label: '89 - OSPF' },
  { value: '132', label: '132 - SCTP' },
  { value: 'custom', label: 'Custom...' },
];

export const IPV6_NEXT_HEADERS: ProtocolOption[] = [
  { value: '0', label: '0 - Hop-by-Hop Options' },
  { value: '6', label: '6 - TCP' },
  { value: '17', label: '17 - UDP' },
  { value: '43', label: '43 - Routing' },
  { value: '44', label: '44 - Fragment' },
  { value: '50', label: '50 - ESP' },
  { value: '51', label: '51 - AH' },
  { value: '58', label: '58 - ICMPv6' },
  { value: '59', label: '59 - No Next Header' },
  { value: '60', label: '60 - Destination Options' },
  { value: 'custom', label: 'Custom...' },
];
