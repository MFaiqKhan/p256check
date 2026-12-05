// FIFA three-letter codes used by the fixtures widget.
export const FIFA_CODES = {
  ZA: 'RSA', // South Africa
  DE: 'GER',
  DK: 'DEN',
  NL: 'NED',
  ES: 'ESP',
  CH: 'SUI',
  PT: 'POR',
  AR: 'ARG',
};

export function flagLabel(iso2) {
  return FIFA_CODES[iso2] ?? iso2;
}

export function isHost(code, tournament) {
  return tournament.hosts.includes(code);
}

// isHost('RSA', { hosts: ['RSA'] }) === true for the 2010 tournament
export const DESC_MAX = 140;
