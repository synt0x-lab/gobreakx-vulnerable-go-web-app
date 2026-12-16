/** A speaker's bio. Speakers format their bio with simple HTML (links,
 * emphasis), so it is shown as markup. */
export function SpeakerBio({ bio }: { bio: string }) {
  // gbx:VA-XSS-02 sink
  return <div className="bio" dangerouslySetInnerHTML={{ __html: bio }} />;
}
