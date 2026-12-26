const passkeyButton = document.querySelector('#passkey');
passkeyButton.disabled = false;
passkeyButton.addEventListener('click', async () => {
  const error = document.querySelector('#passkey-error');
  const options = JSON.parse(document.querySelector('#passkey-options').textContent);
  const create = Boolean(options.user);
  if (!window.PublicKeyCredential || !PublicKeyCredential.parseRequestOptionsFromJSON) {
    error.textContent = 'Use an up-to-date browser on localhost or HTTPS, or choose another method.';
    return;
  }
  passkeyButton.disabled = true;
  passkeyButton.setAttribute('aria-busy', 'true');
  try {
    const credential = create
      ? await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)})
      : await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)});
    document.querySelector('#credential').value = JSON.stringify(credential.toJSON());
    document.querySelector('#passkey-form').requestSubmit();
  } catch {
    error.textContent = 'Passkey verification did not finish. Try again or choose another method.';
    passkeyButton.disabled = false;
    passkeyButton.removeAttribute('aria-busy');
  }
});
