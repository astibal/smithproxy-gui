// The array index is the numeric configuration value used in both editors.
export const profileModes = {
  mode: {label: 'Detection phase', options: ['Disabled', 'Pre-read', 'Post-read']},
  ocsp_mode: {label: 'OCSP certificate checks', options: ['Disabled', 'Leaf certificate', 'Full chain']},
  ocsp_stapling_mode: {label: 'OCSP stapling policy', options: ['Loose', 'Strict', 'Required']},
  failed_certcheck_override_timeout_type: {label: 'Override timeout behavior', options: ['Absolute expiry', 'Idle expiry']},
} as const;

export type ProfileMode = keyof typeof profileModes;

export function profileModeLabel(field: ProfileMode, value: unknown): string {
  return typeof value === 'number' ? profileModes[field].options[value] ?? 'Unknown' : 'Unknown';
}
