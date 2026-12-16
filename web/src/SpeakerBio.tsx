// Author-tree switch between the two builds' components; the exported trees
// contain only their own component under this name (see export.yaml).
import { SpeakerBio as Secure } from "./SpeakerBio.secure";
import { SpeakerBio as Vulnerable } from "./SpeakerBio.vuln";

export const SpeakerBio = import.meta.env.VITE_GBX_SECURE === "1" ? Secure : Vulnerable;
