(function () {
  var form = document.querySelector('form[data-formr="{{ form_id }}"]');
  if (!form) return;
  var button = form.querySelector('[type="submit"]');
  var status = form.querySelector('[data-formr-status]');
  var label = button ? button.textContent : '';

  function each(list, fn) {
    Array.prototype.forEach.call(list, fn);
  }

  function show(message) {
    if (status) status.textContent = message;
    if (button) {
      button.disabled = false;
      button.textContent = label;
    }
  }

  /* A field the server refused is marked and gets its message right under
     it, so that the visitor sees what to change without hunting for it. */

  function controls(name) {
    return form.querySelectorAll('[name="' + name + '"]');
  }

  function errorId(name) {
    return 'formr-error-{{ form_id }}-' + name;
  }

  function clearError(name) {
    var message = form.querySelector('#' + errorId(name));
    if (message) message.parentNode.removeChild(message);
    var list = controls(name);
    each(list, function (control) {
      control.removeAttribute('aria-invalid');
      // Keep whatever description the page itself had given the field.
      var others = (control.getAttribute('aria-describedby') || '')
        .split(/\s+/)
        .filter(function (id) {
          return id && id !== errorId(name);
        });
      if (others.length) {
        control.setAttribute('aria-describedby', others.join(' '));
      } else {
        control.removeAttribute('aria-describedby');
      }
    });
    // A group of radio buttons or checkboxes wears the mark on its title.
    var group = list.length > 1 ? list[0].closest('fieldset') : null;
    if (group) group.classList.remove('formr-invalid');
  }

  function clearErrors() {
    var names = [];
    each(form.querySelectorAll('[aria-invalid]'), function (control) {
      if (control.name && names.indexOf(control.name) < 0) names.push(control.name);
    });
    each(names, clearError);
  }

  function showError(name, text) {
    // Only a plain name may go into a selector.
    if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(name)) return;
    var list = controls(name);
    if (!list.length) return;
    var last = list[list.length - 1];
    var message = document.createElement('span');
    message.className = 'formr-error';
    message.id = errorId(name);
    message.textContent = text;
    // Under the whole field, or under the last option of a group.
    var anchor = last.closest('label') || last;
    anchor.parentNode.insertBefore(message, anchor.nextSibling);
    each(list, function (control) {
      control.setAttribute('aria-invalid', 'true');
    });
    var described = list[0].getAttribute('aria-describedby');
    list[0].setAttribute('aria-describedby', described ? described + ' ' + message.id : message.id);
    var group = list.length > 1 ? last.closest('fieldset') : null;
    if (group) group.classList.add('formr-invalid');
  }

  // In the order the fields appear on the page, whatever order the server
  // listed them in.
  function showErrors(errors) {
    var names = [];
    each(form.elements, function (control) {
      if (
        control.name &&
        names.indexOf(control.name) < 0 &&
        Object.prototype.hasOwnProperty.call(errors, control.name)
      ) {
        names.push(control.name);
      }
    });
    each(names, function (name) {
      showError(name, errors[name]);
    });
  }

  // A field being corrected stops looking wrong.
  function forgetError(event) {
    var control = event.target;
    if (control && control.name && control.getAttribute('aria-invalid')) clearError(control.name);
  }
  form.addEventListener('input', forgetError);
  form.addEventListener('change', forgetError);

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    clearErrors();
    if (button) {
      button.disabled = true;
      button.textContent = 'Sending\u2026';
    }
    if (status) status.textContent = '';

    fetch(form.action, { method: 'POST', body: new FormData(form) })
      .then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (body) {
          var ok = response.ok && body.ok !== false;
          return {
            ok: ok,
            message: body.message || (ok ? 'Thank you!' : 'Your submission could not be sent (' + response.status + '). Please try again.'),
            fields: ok ? null : body.fields
          };
        });
      })
      .then(function (result) {
        if (result.ok) form.reset();
        if (result.fields) showErrors(result.fields);
        show(result.message);
        // Take the visitor to the first field to change; otherwise bring them
        // back to the button, which lost the focus while it was disabled.
        var first = form.querySelector('[aria-invalid]');
        if (first) first.focus();
        else if (button) button.focus();
      })
      .catch(function () {
        show('Something went wrong. Please check your connection and try again.');
      });
  });
})();
