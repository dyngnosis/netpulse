/* Netpulse — shared JS utilities */

// Expose current_user role to templates via a data attribute on <body> if needed.
// Currently all interactive logic lives inline in the templates.

// Auto-dismiss flash alerts after 6 seconds.
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.alert.alert-success, .alert.alert-info').forEach(el => {
    setTimeout(() => {
      const alert = bootstrap.Alert.getOrCreateInstance(el);
      if (alert) alert.close();
    }, 6000);
  });
});
