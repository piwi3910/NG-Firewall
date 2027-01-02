import type { Topic } from "../help";

/** Help behind the question marks of pages/modules.tsx. */
export const texts = {
  environment: { doc: "containers#files-commands-and-names", text: "Values are stored as secrets." },
  command: { doc: "containers#files-commands-and-names", text: "Program to start, with its first arguments, one on each line, such as /bin/sh and -c. It overrides the entrypoint of the image. Empty: the entrypoint of the image." },
  workingDirectory: { doc: "containers#files-commands-and-names", text: "Absolute path in which the program starts, such as /app. Empty: WORKDIR of the image." },
  group: { doc: "containers#files-commands-and-names", text: "Primary group of the process, 0 to 65535. Empty: the group of the image. The pod has a user namespace, so 0 has no rights on the firewall." },
  readOnly: { doc: "containers#files-commands-and-names", text: "Mounts the file system of the image read-only. Only the persistent and shared volumes stay writable. Off by default." },
  files: { doc: "containers#files-commands-and-names", text: "Files mounted read-only into the container, such as /etc/nginx/nginx.conf. Up to 1 MB each. The content is stored as a secret and is never shown again. A file that begins with #! is executable. A change restarts the pod." },
  sharedDirectories: { doc: "containers#files-commands-and-names", text: "Persistent volumes that several containers of this pod mount. The same name is the same volume. Subpath mounts only a directory in it, such as uploads. The data stays on this firewall when the pod is replaced." },
  hosts: { doc: "containers#files-commands-and-names", text: "Entries in /etc/hosts of this pod: a hostname such as db and its IPv4 address or address object. Other devices do not resolve them." },
  name: { doc: "containers", text: "Name of the pod, in lowercase letters, digits and dashes, such as web." },
  image: { doc: "containers", text: "Image reference with its registry and tag, such as docker.io/library/nginx:1.29. Name the version, so that it only changes when you change it. Only public registries." },
  interface: { doc: "containers", text: "Bridge with a static address, to which the pod is connected. Its zone decides about the traffic of the pod. A bridge without member interfaces keeps pods apart from your other devices." },
  address: { doc: "containers", text: "auto takes a free one in the network of the bridge. Policies for the container follow when you change it." },
  hostPart: { doc: "containers", text: "The beginning is the IPv6 network of the bridge. Empty means an address of its own choice." },
  volumes: { doc: "containers", text: "Mount paths whose data is kept on this firewall when the pod is replaced, such as /data. Empty: everything that the program writes is lost at the next restart." },
  arguments: { doc: "containers#files-commands-and-names", text: "Arguments for the entrypoint or the command, one on each line, such as --port=8080. Empty: CMD of the image." },
  user: { doc: "containers#files-commands-and-names", text: "User that runs the process, 0 to 65535. Empty: USER of the image. Set it when the program may not write to its volumes. The pod has a user namespace, so 0 is root in the container and has no rights on the firewall." },
  waitFor: { doc: "containers", text: "IPv4 address and TCP port that have to answer before the container starts, such as 192.168.50.11:5432. For a sidecar container of this pod, use 127.0.0.1 and its port." },
  companions: { doc: "containers#pods-containers-that-belong-together", text: "More containers in the same pod, such as the database of an app. They share its address and reach each other at 127.0.0.1." },
  once: { doc: "containers#pods-containers-that-belong-together", text: "Runs to completion before the following sidecar containers and the main container start, such as a database migration. Off: it keeps running." },
} satisfies Record<string, Topic>;
