// Site settings. Leave a value empty to hide what depends on it.
window.P256CHECK = {
  // Live checker endpoint (api/check.py on Vercel, or server.py anywhere), e.g. "https://example.vercel.app/api/check".
  // Empty: the checker answers from the daily scoreboard and shows the one-line command for other hosts.
  api: "",
  // Public repository, used for links and the install line.
  repo: "https://github.com/MFaiqKhan/p256check",
  // Form for bulk checks and renewal alerts (Tally, Google Forms, a GitHub issue template ...).
  alertUrl: "",
  // Package name for the install lines.
  pkg: "p256check",
};
