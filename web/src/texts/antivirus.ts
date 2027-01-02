import type { Topic } from "../help";

/** Help behind the question marks of pages/antivirus.tsx. */
export const texts = {
  malwareScanning: { doc: "malware-scanning", text: "Gateway antivirus with ClamAV for downloads over HTTP, and over HTTPS where the policy decrypts it. Policies choose the traffic to scan." },
  off: { doc: "malware-scanning", text: "Downloads are not scanned. Uses no memory." },
  detect: { doc: "malware-scanning#turn-it-on", text: "Logs malware and lets it pass. Good for a test before blocking.\n\nNeeds 1 to 2 GB of memory, and Kubernetes about 550 MB, once for all modules. Files pass until the signatures are downloaded." },
  block: { doc: "malware-scanning#what-happens-to-a-file", text: "Blocks downloads with malware. The browser shows a block page, or the download fails.\n\nNeeds 1 to 2 GB of memory, and Kubernetes about 550 MB, once for all modules." },
  onFailure: { doc: "malware-scanning#settings", text: 
      "Failure mode while the scanner starts or is down:\n" +
      "- Fail open: files pass without a scan. This is the default\n" +
      "- Fail closed: policies that scan allow no web traffic",
  },
  maxSize: { doc: "malware-scanning#settings", text: "Maximum file size in MB, 1 to 1000. The default is 100. Larger files pass without a scan. A higher limit needs more memory and delays downloads." },
  exceptFileTypes: { doc: "malware-scanning#settings", text: "File type objects that are passed without a scan, such as disk images or video. Saves time on large files. A file must have the name and the content of the type, so a program named `film.mp4` is still scanned." },
  exceptHosts: { doc: "malware-scanning#settings", text: "Domains whose downloads are not scanned, such as `example.com` with all subdomains. For trusted sources with large files. Domain lists work too." },
  ports: { doc: "malware-scanning#settings", text: "Ports on which unencrypted HTTP is expected. Ports, ranges and services such as `http`. Empty uses 80 and 8080. The ones for TLS are set under SSL inspection." },
} satisfies Record<string, Topic>;
