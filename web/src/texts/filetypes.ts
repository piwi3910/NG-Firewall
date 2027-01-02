import type { Topic } from "../help";

/** Help behind the question marks of pages/filetypes.tsx. */
export const texts = {
  fileTypes: { doc: "file-types", text: "Named lists of file extensions for file blocking in policies, the proxy, the reverse proxy and malware scanning exceptions. Where the firewall sees the content, it also recognizes files with another name." },
  readyMade: { doc: "file-types#ready-made-file-types", text: "Predefined types for executables, scripts, archives, Office macros and others. They cannot be edited, and updates can extend them. To change one, add a file type with the same name, which then replaces it." },
  extensions: { doc: "file-types#your-own-file-types", text: "File name extensions without a dot, such as `exe` or `tar.gz`. Case does not matter." },
  members: { doc: "file-types#your-own-file-types", text: "Other file types that this one includes, such as `archives`. Later changes to them count here too." },
} satisfies Record<string, Topic>;
