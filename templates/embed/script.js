(function () {
  var form = document.querySelector('form[data-formr="{{ form_id }}"]');
  if (!form) return;
  var button = form.querySelector('[type="submit"]');
  var status = form.querySelector('[data-formr-status]');
  var label = button ? button.textContent : '';

  function show(message) {
    if (status) status.textContent = message;
    if (button) {
      button.disabled = false;
      button.textContent = label;
    }
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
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
            message: body.message || (ok ? 'Thank you!' : 'Your submission could not be sent (' + response.status + '). Please try again.')
          };
        });
      })
      .then(function (result) {
        if (result.ok) form.reset();
        show(result.message);
      })
      .catch(function () {
        show('Something went wrong. Please check your connection and try again.');
      });
  });
})();
