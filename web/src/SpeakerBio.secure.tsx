/** A speaker's bio, as text: React escapes it, and line breaks are kept by
 * the bio style. Markup in a bio is shown, never interpreted. */
export function SpeakerBio({ bio }: { bio: string }) {
  // gbx:VA-XSS-02 sink
  return <div className="bio">{bio}</div>;
}
