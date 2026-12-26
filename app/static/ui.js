// Authenticator apps sometimes copy the six digits in two groups.
document.querySelector('.otp')?.addEventListener('input', event => {
  const field = event.target;
  field.value = field.value.replace(/\s/g, '');
});

// All forms still submit through Flask with their original CSRF tokens.
const upload = document.querySelector('#upload');
if (upload) {
  const drop = document.querySelector('#drop');
  const input = document.querySelector('#file');
  const selection = document.querySelector('#selection');
  upload.classList.add('enhanced');

  function showSelection() {
    const file = input.files[0];
    const tooLarge = file && file.size > 10 * 1024 * 1024;
    input.setCustomValidity(tooLarge ? 'Choose a file of at most 10 MB.' : '');
    selection.classList.toggle('invalid', Boolean(tooLarge));
    selection.textContent = file ? file.name + ' · ' + (tooLarge ? 'Over the 10 MB limit' :
      file.size.toLocaleString() + ' bytes') : '';
  }
  input.addEventListener('change', showSelection);
  drop.addEventListener('dragover', event => {
    event.preventDefault();
    drop.classList.add('drag');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
  drop.addEventListener('drop', event => {
    event.preventDefault();
    drop.classList.remove('drag');
    const files = event.dataTransfer.files;
    if (files.length !== 1) {
      input.value = '';
      input.setCustomValidity('');
      selection.textContent = 'Choose one file at a time.';
      selection.classList.add('invalid');
      return;
    }
    input.files = files;
    showSelection();
  });
}

document.addEventListener('submit', event => {
  const form = event.target;
  const button = event.submitter || form.querySelector('button');
  if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (button) {
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
  }
});
window.addEventListener('pageshow', () => {
  document.querySelectorAll('button[aria-busy]').forEach(button => {
    button.disabled = false;
    button.removeAttribute('aria-busy');
  });
});

if ('IntersectionObserver' in window && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (entry.isIntersecting) {
        entry.target.classList.add('enter');
        observer.unobserve(entry.target);
      }
    }
  });
  document.querySelectorAll('.reveal').forEach(element => observer.observe(element));
}
