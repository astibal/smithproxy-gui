import {html, nothing, type TemplateResult} from 'lit';

export type CapabilityBootstrapState = 'discovering' | 'refreshing' | 'ready' | 'unavailable';

export interface AdministratorLoginViewModel {
  blocked?: string;
  administratorName: string;
  password: string;
  initialPasswordRequired: boolean;
  newPassword: string;
  passwordConfirmation: string;
  error: string | undefined;
  notice: string | undefined;
  busy: boolean;
  updateAdministratorName(name: string): void;
  updatePassword(password: string): void;
  updateNewPassword(password: string): void;
  updatePasswordConfirmation(password: string): void;
  submit(): void;
}

export interface BackendTrustFailureViewModel {
  systemDetail: string;
  checkedAtUnixMs: number | null;
  capabilityCheckedAtUnixMs: number | null;
  bootstrapState: CapabilityBootstrapState;
  timeLabel(value: number | null): string;
  retry(): void;
}

/** Renders the only anonymous standalone workflow: administrator authentication. */
export function renderAdministratorLogin(model: AdministratorLoginViewModel): TemplateResult {
  const validName = /^[A-Za-z0-9._@-]{1,64}$/u.test(model.administratorName.trim());
  const validPassword = model.password.length <= 256;
  const validNewPassword = model.newPassword.length > 0 && model.newPassword.length <= 256;
  const confirmedNewPassword = validNewPassword && model.newPassword === model.passwordConfirmation;
  const credentialsReady = model.initialPasswordRequired ? confirmedNewPassword : validPassword;
  const mismatch = model.passwordConfirmation.length > 0 && !confirmedNewPassword;
  const disabled = Boolean(model.blocked) || model.busy || !validName || !credentialsReady;
  const submitLabel = model.busy
    ? 'Signing in…'
    : model.initialPasswordRequired ? 'Set password and sign in' : 'Sign in';

  return html`<main class="auth-shell">
    <form class="auth-card" @submit=${(event: SubmitEvent) => {
      event.preventDefault();
      if (!disabled) model.submit();
    }}>
      <div class="brand"><span class="brand-mark">S</span><span>Smithproxy</span></div>
      <h1>Administrator login</h1>
      ${model.blocked ? html`<p class="error" role="alert">${model.blocked}</p>` : nothing}
      <label>Administrator
        <input ?disabled=${Boolean(model.blocked)} type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64"
          .value=${model.administratorName}
          @input=${(event: Event) => {
            const input = event.currentTarget;
            if (input instanceof HTMLInputElement) model.updateAdministratorName(input.value);
          }}>
      </label>
      ${!model.blocked && model.initialPasswordRequired ? html`
        <label>New password
          <input type="password" autocomplete="new-password" maxlength="256"
            .value=${model.newPassword}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) model.updateNewPassword(input.value);
            }}>
        </label>
        <label>Confirm new password
          <input type="password" autocomplete="new-password" maxlength="256"
            aria-invalid=${mismatch} aria-describedby="password-feedback"
            .value=${model.passwordConfirmation}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) model.updatePasswordConfirmation(input.value);
            }}>
        </label>
        <p id="password-feedback" role="status" class="error">${mismatch ? 'Passwords do not match.' : ''}</p>
      ` : html`
        <label>Password
          <input ?disabled=${Boolean(model.blocked)} type="password" autocomplete="current-password" maxlength="256"
            .value=${model.password}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) model.updatePassword(input.value);
            }}>
        </label>
      `}
      ${!model.blocked && model.notice ? html`<p class="metrics-message success" role="status">
        ${model.notice}
      </p>` : nothing}
      ${!model.blocked && model.error ? html`<p class="error" role="alert">${model.error}</p>` : nothing}
      <button class="primary" type="submit"
        ?disabled=${disabled}>
        ${submitLabel}
      </button>
    </form>
  </main>`;
}

/** Hides the administrator workspace when backend-to-Core trust is unavailable. */
export function renderBackendTrustFailure(model: BackendTrustFailureViewModel): TemplateResult {
  const checkedAt = model.checkedAtUnixMs ?? model.capabilityCheckedAtUnixMs;
  const credentialUnavailable = model.systemDetail.includes('runtime credential is unavailable');
  const coreStatus = credentialUnavailable ? 'Not checked' : 'Reachable';
  const authenticationStatus = credentialUnavailable ? 'Credential unavailable' : 'Rejected';
  const coreResponse = credentialUnavailable ? 'Request not attempted' : '401/403 Unauthorized';

  return html`<main class="auth-shell">
    <section class="auth-card trust-failure-card" role="alert">
      <div class="brand"><span class="brand-mark">S</span><span>Smithproxy</span></div>
      <h1>Backend-to-Core authentication failed</h1>
      <p>${credentialUnavailable
        ? 'The GUI backend cannot load its Smithproxy Core management credential.'
        : 'The GUI backend can reach Smithproxy Core, but its management credential was rejected.'}
        The administrator workspace is hidden until trust is restored.</p>
      <table class="trust-failure-summary" aria-label="Backend-to-Core trust status">
        <tbody>
          <tr><th scope="row">GUI backend</th><td>Running</td></tr>
          <tr><th scope="row">Smithproxy Core</th><td>${coreStatus}</td></tr>
          <tr><th scope="row">Authentication</th><td class="trust-failure-detail">${authenticationStatus}</td></tr>
          <tr><th scope="row">Core response</th><td>${coreResponse}</td></tr>
          <tr><th scope="row">Last check</th><td>${model.timeLabel(checkedAt)}</td></tr>
        </tbody>
      </table>
      <p>Check Smithproxy GUI logs for the credential file or Core rejection details.</p>
      <button class="primary" type="button"
        ?disabled=${model.bootstrapState === 'refreshing'}
        @click=${() => model.retry()}>
        ${model.bootstrapState === 'refreshing' ? 'Retrying…' : 'Retry connection'}
      </button>
    </section>
  </main>`;
}
