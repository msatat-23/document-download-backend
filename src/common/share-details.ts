export function remainingDownloads(share: {
  maxDownloads: number | null;
  downloadCount: number;
}) {
  return share.maxDownloads === null
    ? null
    : Math.max(0, share.maxDownloads - share.downloadCount);
}
