import {
  AES_ITERATIONS,
  CryptoError,
  decryptAsymmetric,
  decryptSymmetric,
  encryptAsymmetric,
  encryptSymmetric,
  generateAesKey,
  generateRsaPair,
  hashMessage,
  matchHash,
} from './crypto-atelier.js';

const $ = (id) => document.getElementById(id);

const ERRORS = {
  'empty-message': 'Écrivez le message à traiter.',
  'empty-password': 'Indiquez la phrase secrète.',
  'empty-key': 'Indiquez la clé AES, ou générez-en une.',
  'aes-length': 'Cette clé n’est pas une clé AES-256 valide. Elle fait 32 octets, écrits en base64.',
  base64: 'Un champ contient un bloc illisible. Collez la clé ou le message chiffré en entier.',
  'bad-envelope': 'Ce texte n’est pas un message chiffré produit par l’atelier. Collez le bloc JSON complet.',
  'needs-password': 'Ce message a été chiffré avec une phrase secrète. Saisissez cette phrase.',
  'needs-raw-key': 'Ce message a été chiffré avec une clé AES. Collez cette clé.',
  'auth-failed': 'Lecture impossible. La clé ne correspond pas, ou le message chiffré a été modifié.',
  'bad-public': 'La clé publique est illisible. Collez un bloc qui commence par BEGIN PUBLIC KEY.',
  'bad-private': 'La clé privée est illisible. Collez un bloc qui commence par BEGIN PRIVATE KEY.',
  'needs-public': 'Collez la clé publique : c’est elle qui chiffre.',
  'needs-private': 'Collez la clé privée : c’est elle qui déchiffre.',
  'bad-hash': 'Choisissez SHA-256, SHA-384 ou SHA-512.',
  'bad-rsa-size': 'Choisissez une taille de 2048, 3072 ou 4096 bits.',
  'rsa-failed': 'Impossible de générer cette paire. Essayez 2048 bits.',
  'too-large': 'Le message dépasse 500 000 caractères.',
  'secret-long': 'La phrase secrète est trop longue.',
  'bad-mode': 'Choisissez une phrase secrète ou une clé AES.',
  webcrypto: 'Le chiffrement du navigateur est indisponible. Ouvrez la page en http://localhost, pas en fichier local.',
};

const NOTES = {
  symmetric: {
    encrypt: 'La même phrase, ou la même clé, relira le message.',
    decrypt: 'Collez le message chiffré et le secret qui a servi à l’écrire.',
  },
  asymmetric: {
    encrypt: 'Seule la clé publique est nécessaire pour chiffrer.',
    decrypt: 'Seule la clé privée correspondante peut lire le message.',
  },
  hash: {
    encrypt: 'L’empreinte est à sens unique. Pour la vérifier, collez aussi l’empreinte attendue.',
    decrypt: 'L’empreinte est à sens unique. Pour la vérifier, collez aussi l’empreinte attendue.',
  },
};

const state = {
  method: 'symmetric',
  operation: 'encrypt',
  hash: 'SHA-256',
};

let busy = false;
let lastResult = null;

const output = $('output');
const runButton = $('run');

function errorText(error) {
  if (error instanceof CryptoError && ERRORS[error.code]) return ERRORS[error.code];
  return 'Le calcul a échoué. Vérifiez les champs, puis réessayez.';
}

function setStatus(text) {
  $('status').textContent = text;
}

function clearError() {
  const alert = $('alert');
  alert.hidden = true;
  alert.textContent = '';
}

function showError(error) {
  const alert = $('alert');
  const text = errorText(error);
  alert.hidden = false;
  alert.textContent = text;
  setStatus(text);
}

function keyMode() {
  return document.querySelector('input[name="key-mode"]:checked').value;
}

function syncResultActions() {
  const hasText = Boolean(output.value);
  const copyButton = $('copy');
  copyButton.disabled = !hasText;
  $('download').disabled = !hasText;
  $('copy-alt').hidden = !lastResult?.alt;
  $('to-decrypt').hidden = !(lastResult?.canDecrypt && state.operation === 'encrypt');
  if (copyButton.textContent !== 'Copié') {
    copyButton.textContent = lastResult?.hex ? 'Copier l’hex' : 'Copier';
  }
}

function clearResult() {
  lastResult = null;
  output.value = '';
  $('plate').dataset.state = 'idle';
  $('plate-kicker').textContent = 'Résultat';
  $('plate-meta').textContent = 'En attente';
  syncResultActions();
}

function showResult({ kicker, meta, text, plateState, filename, mime, alt, canDecrypt, channel }) {
  lastResult = { text, filename, mime, alt, canDecrypt, channel };
  $('plate-kicker').textContent = kicker;
  $('plate-meta').textContent = meta;
  output.value = text;
  $('plate').dataset.state = plateState;
  syncResultActions();
  setStatus(`${kicker}. ${meta}`);
  if (window.matchMedia('(max-width: 800px)').matches) {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    $('plate').scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  }
}

function render() {
  const { method, operation } = state;
  const encrypting = operation === 'encrypt';

  document.querySelectorAll('[data-method]').forEach((button) => {
    button.setAttribute('aria-pressed', String(button.dataset.method === method));
  });
  $('op-encrypt').setAttribute('aria-pressed', String(encrypting));
  $('op-decrypt').setAttribute('aria-pressed', String(!encrypting));
  $('ops').hidden = method === 'hash';

  $('group-sym').hidden = method !== 'symmetric';
  $('group-asym').hidden = method !== 'asymmetric';
  $('group-hash').hidden = method !== 'hash';

  const raw = method === 'symmetric' && encrypting && keyMode() === 'raw';
  $('sym-mode').hidden = !(method === 'symmetric' && encrypting);
  $('sym-generate').hidden = !raw;
  $('sym-reveal-label').hidden = raw;
  $('sym-message-wrap').hidden = !(method === 'symmetric' && encrypting);
  $('sym-cipher-wrap').hidden = !(method === 'symmetric' && !encrypting);
  $('sym-secret').classList.toggle('mono', raw || (!encrypting && method === 'symmetric'));

  if (method === 'symmetric' && encrypting && raw) {
    $('sym-secret-label').textContent = 'Clé AES-256 (base64)';
    $('sym-secret').type = 'text';
    $('sym-secret').placeholder = 'Collez une clé, ou générez-la';
    $('sym-hint').textContent = '32 octets en base64. La personne qui déchiffre a besoin de cette même clé.';
  } else if (method === 'symmetric' && encrypting) {
    $('sym-secret-label').textContent = 'Phrase secrète';
    $('sym-secret').type = $('sym-reveal').checked ? 'text' : 'password';
    $('sym-secret').placeholder = 'Une longue phrase que vous retenez';
    $('sym-hint').textContent = 'Elle sert à fabriquer la clé AES. Une phrase longue tient mieux qu’un mot court.';
  } else if (method === 'symmetric') {
    $('sym-secret-label').textContent = 'Phrase secrète ou clé AES';
    $('sym-secret').type = $('sym-reveal').checked ? 'text' : 'password';
    $('sym-secret').placeholder = 'Le secret utilisé au chiffrement';
    $('sym-hint').textContent = 'Phrase si le message a été chiffré avec une phrase. Clé AES sinon.';
  }

  $('public-wrap').classList.toggle('is-needed', method === 'asymmetric' && encrypting);
  $('private-wrap').classList.toggle('is-needed', method === 'asymmetric' && !encrypting);
  $('asym-message-wrap').hidden = !(method === 'asymmetric' && encrypting);
  $('asym-cipher-wrap').hidden = !(method === 'asymmetric' && !encrypting);

  $('work-note').textContent = NOTES[method][operation];
  if (!busy) {
    if (method === 'hash') runButton.textContent = 'Calculer l’empreinte';
    else if (encrypting) runButton.textContent = 'Chiffrer le message';
    else runButton.textContent = 'Déchiffrer le message';
  }

  if (!output.value) {
    if (method === 'hash') output.placeholder = 'L’empreinte s’affichera ici.';
    else if (encrypting) output.placeholder = 'Le message chiffré s’affichera ici.';
    else output.placeholder = 'Le message en clair s’affichera ici.';
    $('plate-kicker').textContent = 'Résultat';
    $('plate-meta').textContent = method === 'hash' ? 'SHA-2 · sens unique' : 'En attente';
  }
  syncResultActions();
}

function setMethod(method) {
  state.method = method;
  clearResult();
  clearError();
  render();
}

function setOperation(operation) {
  state.operation = operation;
  clearResult();
  clearError();
  render();
}

async function withBusy(work, label, button = runButton) {
  if (busy) return;
  busy = true;
  clearError();
  button.disabled = true;
  runButton.disabled = true;
  const previous = button.textContent;
  button.textContent = label;
  try {
    await work();
  } catch (error) {
    showError(error);
  } finally {
    busy = false;
    button.disabled = false;
    runButton.disabled = false;
    if (button !== runButton) button.textContent = previous;
    render();
  }
}

async function run(event) {
  event.preventDefault();
  await withBusy(async () => {
    if (state.method === 'symmetric' && state.operation === 'encrypt') {
      const result = await encryptSymmetric({
        message: $('sym-message').value,
        mode: keyMode(),
        secret: $('sym-secret').value,
      });
      showResult({
        kicker: 'Message chiffré',
        meta: result.meta,
        text: result.text,
        plateState: 'good',
        filename: 'message-chiffre.json',
        mime: 'application/json',
        canDecrypt: true,
        channel: 'sym',
      });
      return;
    }
    if (state.method === 'symmetric') {
      const result = await decryptSymmetric({
        envelopeText: $('sym-cipher').value,
        secret: $('sym-secret').value,
      });
      showResult({
        kicker: 'Message en clair',
        meta: result.meta,
        text: result.text,
        plateState: 'good',
        filename: 'message-clair.txt',
        mime: 'text/plain',
      });
      return;
    }
    if (state.method === 'asymmetric' && state.operation === 'encrypt') {
      const result = await encryptAsymmetric({
        message: $('asym-message').value,
        publicKeyPem: $('public-key').value,
      });
      showResult({
        kicker: 'Message chiffré',
        meta: result.meta,
        text: result.text,
        plateState: 'good',
        filename: 'message-chiffre.json',
        mime: 'application/json',
        canDecrypt: true,
        channel: 'asym',
      });
      return;
    }
    if (state.method === 'asymmetric') {
      const result = await decryptAsymmetric({
        envelopeText: $('asym-cipher').value,
        privateKeyPem: $('private-key').value,
      });
      showResult({
        kicker: 'Message en clair',
        meta: result.meta,
        text: result.text,
        plateState: 'good',
        filename: 'message-clair.txt',
        mime: 'text/plain',
      });
      return;
    }
    const digest = await hashMessage($('hash-message').value, state.hash);
    const verdict = matchHash($('hash-expected').value, digest);
    const verdictText = verdict === null
      ? 'hexadécimal et base64'
      : verdict
        ? 'l’empreinte correspond'
        : 'l’empreinte ne correspond pas';
    showResult({
      kicker: 'Empreinte',
      meta: `${digest.algorithm} · ${verdictText}`,
      text: `${digest.algorithm}\n\n${digest.hex}\n\nBase64\n${digest.base64}`,
      plateState: verdict === false ? 'bad' : 'good',
      filename: 'empreinte.txt',
      mime: 'text/plain',
      alt: digest.base64,
    });
    lastResult.hex = digest.hex;
  }, 'Calcul…');
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  }
}

function downloadResult() {
  if (!lastResult) return;
  const blob = new Blob([lastResult.text], { type: lastResult.mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = lastResult.filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function prepareDecrypt() {
  if (!lastResult?.canDecrypt) return;
  const field = lastResult.channel === 'sym' ? $('sym-cipher') : $('asym-cipher');
  field.value = lastResult.text;
  state.operation = 'decrypt';
  render();
  const kept = lastResult.channel === 'asym'
    ? 'La clé privée n’a pas bougé.'
    : 'Le secret n’a pas bougé.';
  setStatus(`Le message chiffré est en place. ${kept} Lancez le déchiffrement.`);
  field.focus();
}

document.querySelectorAll('[data-method]').forEach((button) => {
  button.addEventListener('click', () => setMethod(button.dataset.method));
});

$('op-encrypt').addEventListener('click', () => setOperation('encrypt'));
$('op-decrypt').addEventListener('click', () => setOperation('decrypt'));

document.querySelectorAll('input[name="key-mode"]').forEach((input) => {
  input.addEventListener('change', render);
});

$('sym-reveal').addEventListener('change', render);

document.querySelectorAll('[data-hash]').forEach((button) => {
  button.addEventListener('click', () => {
    state.hash = button.dataset.hash;
    document.querySelectorAll('[data-hash]').forEach((item) => {
      item.setAttribute('aria-pressed', String(item === button));
    });
  });
});

$('sheet').addEventListener('submit', run);

$('sym-generate').addEventListener('click', () => {
  withBusy(async () => {
    const key = await generateAesKey();
    $('sym-secret').value = key;
    $('sym-secret').focus();
    $('sym-secret').select();
    setStatus('Clé AES-256 générée. Copiez-la : elle n’est pas enregistrée.');
  }, 'Génération…', $('sym-generate'));
});

$('rsa-generate').addEventListener('click', () => {
  withBusy(async () => {
    const size = Number($('rsa-size').value);
    const pair = await generateRsaPair(size);
    $('public-key').value = pair.publicKeyPem;
    $('private-key').value = pair.privateKeyPem;
    setStatus(`Paire RSA-${size} générée. Copiez les deux clés : rien n’est enregistré.`);
  }, 'Génération…', $('rsa-generate'));
});

$('copy').addEventListener('click', async () => {
  if (!output.value) return;
  await copyText(lastResult?.hex || output.value);
  const button = $('copy');
  const previous = button.textContent;
  button.textContent = 'Copié';
  setStatus('Copié dans le presse-papiers.');
  window.setTimeout(() => {
    button.textContent = previous;
  }, 1400);
});

$('copy-alt').addEventListener('click', async () => {
  if (!lastResult?.alt) return;
  await copyText(lastResult.alt);
  $('copy-alt').textContent = 'Copié';
  window.setTimeout(() => {
    $('copy-alt').textContent = 'Copier le base64';
  }, 1400);
});

$('download').addEventListener('click', downloadResult);
$('to-decrypt').addEventListener('click', prepareDecrypt);

document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
    event.preventDefault();
    run(event);
  }
});

$('iter-count').textContent = new Intl.NumberFormat('fr-FR').format(AES_ITERATIONS);
render();
