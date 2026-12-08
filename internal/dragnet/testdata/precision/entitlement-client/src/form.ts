// A licence-key field: the check only reports an error to the form, which is
// validation, not a gate on a feature.
export function validate(licenseKey: { test(s: string): boolean }, value: string): void {
  if (!licenseKey.test(value)) setError('licenseKey', 'Invalid key')
  submitForm(value)
}

declare function setError(field: string, message: string): void
declare function submitForm(value: string): void
