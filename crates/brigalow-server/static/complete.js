// Finishes sign-in without a click. If this doesn't run, the Continue button does the same.
const form = document.forms[0];
form.hidden = true;
form.submit();
