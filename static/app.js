/* FormR admin: the few interactions that htmx does not cover. */
(function () {
  'use strict';

  function slug(value) {
    return value.normalize('NFKD')
      .replace(/[^\w ]+/g, '')
      .trim()
      .toLowerCase()
      .replace(/ +/g, '_')
      .slice(0, 64);
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return Promise.reject(new Error('clipboard unavailable'));
  }

  /* For plain-http deployments where the Clipboard API is not available. */
  function fallbackCopy(source) {
    source.focus();
    source.select();
    try {
      return document.execCommand('copy');
    } catch (error) {
      return false;
    }
  }

  function announce(button, text) {
    var original = button.textContent;
    button.textContent = text;
    window.setTimeout(function () {
      button.textContent = original;
    }, 1500);
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest('button');
    if (!button) return;
    var row = button.closest('.field-row');

    if (row && button.classList.contains('move-up') && row.previousElementSibling) {
      row.parentNode.insertBefore(row, row.previousElementSibling);
    } else if (row && button.classList.contains('move-down') && row.nextElementSibling) {
      row.parentNode.insertBefore(row.nextElementSibling, row);
    } else if (row && button.classList.contains('remove-field')) {
      row.remove();
    } else if (button.classList.contains('copy')) {
      var source = document.getElementById(button.getAttribute('data-target'));
      if (!source) return;
      copyText(source.value).then(function () {
        announce(button, 'Copied!');
      }, function () {
        announce(button, fallbackCopy(source) ? 'Copied!' : 'Select the text and copy it');
      });
    }
  });

  /* Derive the machine name from the label until the admin types their own. */
  document.addEventListener('input', function (event) {
    var input = event.target;
    if (input.classList.contains('f-name')) {
      delete input.dataset.autofilled;
      return;
    }
    if (!input.classList.contains('f-label')) return;
    var name = input.closest('.field-row').querySelector('.f-name');
    if (!name || (name.value && name.dataset.autofilled !== 'true')) return;
    var derived = slug(input.value);
    if (derived) {
      name.value = derived;
      name.dataset.autofilled = 'true';
    }
  });

  /* A group of checkboxes may be left empty, so it cannot be required. The
     box sits outside the part that htmx swaps when the type changes. */
  document.addEventListener('change', function (event) {
    var select = event.target;
    if (select.name !== 'f_type') return;
    var required = select.closest('.field-row').querySelector('[name=f_required]');
    if (required) required.disabled = select.value === 'checkboxes';
  });
})();
