using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Models;

public enum FieldEditor
{
    Text,
    Secret,
    Multiline,
    SecretMultiline,
    Choice,
}

/// <summary>One type-specific field: how to edit it and how to copy / reveal it.</summary>
/// <remarks><see cref="Index"/> is the field number for <see cref="FieldKind.TypeField"/> (bank account, license, passport).</remarks>
public sealed record FieldSpec(string Key, string Label, FieldEditor Editor, FieldKind Kind, bool IsSecret, IReadOnlyList<string>? Choices = null, uint Index = 0)
{
    public FieldRef? Ref => Kind == FieldKind.Unspecified ? null : new FieldRef { Kind = Kind, Index = Index };

    public bool CanGenerate => Key is "login.password";
}

/// <summary>Data-driven description of every item type (drives both the detail view and the editor).</summary>
public static class ItemFields
{
    private static readonly string[] CardBrands =
        ["Visa", "Mastercard", "American Express", "Discover", "Diners Club", "JCB", "Maestro", "UnionPay", "RuPay", "Other"];

    private static readonly string[] Months = [.. Enumerable.Range(1, 12).Select(m => m.ToString("00", System.Globalization.CultureInfo.InvariantCulture))];

    private static readonly string[] Titles = ["Mr", "Mrs", "Ms", "Mx", "Dr"];

    private static readonly string[] AccountTypes = ["Checking", "Savings", "Business", "Other"];

    private static FieldSpec T(string key, string label, uint index) => new(key, label, FieldEditor.Text, FieldKind.TypeField, false, null, index);

    private static FieldSpec S(string key, string label, uint index) => new(key, label, FieldEditor.Secret, FieldKind.TypeField, true, null, index);

    public static IReadOnlyList<FieldSpec> For(ItemType type) => type switch
    {
        ItemType.Login =>
        [
            new("login.username", "Username", FieldEditor.Text, FieldKind.Username, false),
            new("login.password", "Password", FieldEditor.Secret, FieldKind.Password, true),
            new("login.totp", "Authenticator key (TOTP)", FieldEditor.Secret, FieldKind.TotpSecret, true),
        ],
        ItemType.Card =>
        [
            new("card.cardholder_name", "Cardholder name", FieldEditor.Text, FieldKind.CardholderName, false),
            new("card.brand", "Brand", FieldEditor.Choice, FieldKind.Unspecified, false, CardBrands),
            new("card.number", "Number", FieldEditor.Secret, FieldKind.CardNumber, true),
            new("card.exp_month", "Expiration month", FieldEditor.Choice, FieldKind.Unspecified, false, Months),
            new("card.exp_year", "Expiration year", FieldEditor.Text, FieldKind.Unspecified, false),
            new("card.code", "Security code", FieldEditor.Secret, FieldKind.CardCode, true),
        ],
        ItemType.Identity =>
        [
            new("identity.title", "Title", FieldEditor.Choice, FieldKind.Unspecified, false, Titles),
            new("identity.first_name", "First name", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.middle_name", "Middle name", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.last_name", "Last name", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.username", "Username", FieldEditor.Text, FieldKind.IdentityUsername, false),
            new("identity.company", "Company", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.email", "Email", FieldEditor.Text, FieldKind.IdentityEmail, false),
            new("identity.phone", "Phone", FieldEditor.Text, FieldKind.IdentityPhone, false),
            new("identity.ssn", "Social security number", FieldEditor.Secret, FieldKind.IdentitySsn, true),
            new("identity.passport_number", "Passport number", FieldEditor.Secret, FieldKind.IdentityPassport, true),
            new("identity.license_number", "License number", FieldEditor.Secret, FieldKind.IdentityLicense, true),
            new("identity.address1", "Address 1", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.address2", "Address 2", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.address3", "Address 3", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.city", "City / town", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.state", "State / province", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.postal_code", "Postal code", FieldEditor.Text, FieldKind.Unspecified, false),
            new("identity.country", "Country", FieldEditor.Text, FieldKind.Unspecified, false),
        ],
        ItemType.SshKey =>
        [
            new("ssh.private_key", "Private key", FieldEditor.SecretMultiline, FieldKind.SshPrivateKey, true),
            new("ssh.public_key", "Public key", FieldEditor.Multiline, FieldKind.SshPublicKey, false),
            new("ssh.fingerprint", "Fingerprint", FieldEditor.Text, FieldKind.SshFingerprint, false),
        ],
        ItemType.BankAccount =>
        [
            T("bank.bank_name", "Bank name", 1),
            T("bank.name_on_account", "Name on account", 2),
            new("bank.account_type", "Account type", FieldEditor.Choice, FieldKind.TypeField, false, AccountTypes, 3),
            S("bank.account_number", "Account number", 4),
            T("bank.routing_number", "Routing number", 5),
            T("bank.branch_number", "Branch number", 6),
            S("bank.pin", "PIN", 7),
            T("bank.swift_code", "SWIFT code", 8),
            S("bank.iban", "IBAN", 9),
            T("bank.bank_contact_phone", "Bank phone", 10),
        ],
        ItemType.DriversLicense =>
        [
            T("license.first_name", "First name", 1),
            T("license.middle_name", "Middle name", 2),
            T("license.last_name", "Last name", 3),
            T("license.date_of_birth", "Date of birth", 4),
            S("license.license_number", "License number", 5),
            T("license.license_class", "License class", 11),
            T("license.issuing_country", "Issuing country", 6),
            T("license.issuing_state", "Issuing state / province", 7),
            T("license.issuing_authority", "Issuing authority", 9),
            T("license.issue_date", "Issue date", 8),
            T("license.expiration_date", "Expiration date", 10),
        ],
        ItemType.Passport =>
        [
            T("passport.given_name", "Given names", 2),
            T("passport.surname", "Surname", 1),
            T("passport.date_of_birth", "Date of birth", 3),
            T("passport.sex", "Sex", 4),
            T("passport.birth_place", "Place of birth", 5),
            T("passport.nationality", "Nationality", 6),
            S("passport.passport_number", "Passport number", 7),
            T("passport.passport_type", "Passport type", 8),
            S("passport.national_identification_number", "National identification number", 13),
            T("passport.issuing_country", "Issuing country", 9),
            T("passport.issuing_authority", "Issuing authority", 10),
            T("passport.issue_date", "Issue date", 11),
            T("passport.expiration_date", "Expiration date", 12),
        ],
        _ => [],
    };

    public static string Get(Item item, string key) => key switch
    {
        "login.username" => item.Login?.Username ?? "",
        "login.password" => item.Login?.Password ?? "",
        "login.totp" => item.Login?.Totp ?? "",
        "card.cardholder_name" => item.Card?.CardholderName ?? "",
        "card.brand" => item.Card?.Brand ?? "",
        "card.number" => item.Card?.Number ?? "",
        "card.exp_month" => item.Card?.ExpMonth ?? "",
        "card.exp_year" => item.Card?.ExpYear ?? "",
        "card.code" => item.Card?.Code ?? "",
        "identity.title" => item.Identity?.Title ?? "",
        "identity.first_name" => item.Identity?.FirstName ?? "",
        "identity.middle_name" => item.Identity?.MiddleName ?? "",
        "identity.last_name" => item.Identity?.LastName ?? "",
        "identity.username" => item.Identity?.Username ?? "",
        "identity.company" => item.Identity?.Company ?? "",
        "identity.email" => item.Identity?.Email ?? "",
        "identity.phone" => item.Identity?.Phone ?? "",
        "identity.ssn" => item.Identity?.Ssn ?? "",
        "identity.passport_number" => item.Identity?.PassportNumber ?? "",
        "identity.license_number" => item.Identity?.LicenseNumber ?? "",
        "identity.address1" => item.Identity?.Address1 ?? "",
        "identity.address2" => item.Identity?.Address2 ?? "",
        "identity.address3" => item.Identity?.Address3 ?? "",
        "identity.city" => item.Identity?.City ?? "",
        "identity.state" => item.Identity?.State ?? "",
        "identity.postal_code" => item.Identity?.PostalCode ?? "",
        "identity.country" => item.Identity?.Country ?? "",
        "ssh.private_key" => item.SshKey?.PrivateKey ?? "",
        "ssh.public_key" => item.SshKey?.PublicKey ?? "",
        "ssh.fingerprint" => item.SshKey?.Fingerprint ?? "",
        "bank.bank_name" => item.BankAccount?.BankName ?? "",
        "bank.name_on_account" => item.BankAccount?.NameOnAccount ?? "",
        "bank.account_type" => item.BankAccount?.AccountType ?? "",
        "bank.account_number" => item.BankAccount?.AccountNumber ?? "",
        "bank.routing_number" => item.BankAccount?.RoutingNumber ?? "",
        "bank.branch_number" => item.BankAccount?.BranchNumber ?? "",
        "bank.pin" => item.BankAccount?.Pin ?? "",
        "bank.swift_code" => item.BankAccount?.SwiftCode ?? "",
        "bank.iban" => item.BankAccount?.Iban ?? "",
        "bank.bank_contact_phone" => item.BankAccount?.BankContactPhone ?? "",
        "license.first_name" => item.DriversLicense?.FirstName ?? "",
        "license.middle_name" => item.DriversLicense?.MiddleName ?? "",
        "license.last_name" => item.DriversLicense?.LastName ?? "",
        "license.date_of_birth" => item.DriversLicense?.DateOfBirth ?? "",
        "license.license_number" => item.DriversLicense?.LicenseNumber ?? "",
        "license.issuing_country" => item.DriversLicense?.IssuingCountry ?? "",
        "license.issuing_state" => item.DriversLicense?.IssuingState ?? "",
        "license.issue_date" => item.DriversLicense?.IssueDate ?? "",
        "license.issuing_authority" => item.DriversLicense?.IssuingAuthority ?? "",
        "license.expiration_date" => item.DriversLicense?.ExpirationDate ?? "",
        "license.license_class" => item.DriversLicense?.LicenseClass ?? "",
        "passport.surname" => item.Passport?.Surname ?? "",
        "passport.given_name" => item.Passport?.GivenName ?? "",
        "passport.date_of_birth" => item.Passport?.DateOfBirth ?? "",
        "passport.sex" => item.Passport?.Sex ?? "",
        "passport.birth_place" => item.Passport?.BirthPlace ?? "",
        "passport.nationality" => item.Passport?.Nationality ?? "",
        "passport.passport_number" => item.Passport?.PassportNumber ?? "",
        "passport.passport_type" => item.Passport?.PassportType ?? "",
        "passport.issuing_country" => item.Passport?.IssuingCountry ?? "",
        "passport.issuing_authority" => item.Passport?.IssuingAuthority ?? "",
        "passport.issue_date" => item.Passport?.IssueDate ?? "",
        "passport.expiration_date" => item.Passport?.ExpirationDate ?? "",
        "passport.national_identification_number" => item.Passport?.NationalIdentificationNumber ?? "",
        _ => "",
    };

    public static void Set(Item item, string key, string value)
    {
        ArgumentNullException.ThrowIfNull(item);
        value ??= "";
        switch (key)
        {
            case "login.username": item.Login.Username = value; break;
            case "login.password": item.Login.Password = value; break;
            case "login.totp": item.Login.Totp = value.Trim(); break;
            case "card.cardholder_name": item.Card.CardholderName = value; break;
            case "card.brand": item.Card.Brand = value; break;
            case "card.number": item.Card.Number = value.Replace(" ", "", StringComparison.Ordinal); break;
            case "card.exp_month": item.Card.ExpMonth = value; break;
            case "card.exp_year": item.Card.ExpYear = value.Trim(); break;
            case "card.code": item.Card.Code = value.Trim(); break;
            case "identity.title": item.Identity.Title = value; break;
            case "identity.first_name": item.Identity.FirstName = value; break;
            case "identity.middle_name": item.Identity.MiddleName = value; break;
            case "identity.last_name": item.Identity.LastName = value; break;
            case "identity.username": item.Identity.Username = value; break;
            case "identity.company": item.Identity.Company = value; break;
            case "identity.email": item.Identity.Email = value; break;
            case "identity.phone": item.Identity.Phone = value; break;
            case "identity.ssn": item.Identity.Ssn = value; break;
            case "identity.passport_number": item.Identity.PassportNumber = value; break;
            case "identity.license_number": item.Identity.LicenseNumber = value; break;
            case "identity.address1": item.Identity.Address1 = value; break;
            case "identity.address2": item.Identity.Address2 = value; break;
            case "identity.address3": item.Identity.Address3 = value; break;
            case "identity.city": item.Identity.City = value; break;
            case "identity.state": item.Identity.State = value; break;
            case "identity.postal_code": item.Identity.PostalCode = value; break;
            case "identity.country": item.Identity.Country = value; break;
            case "ssh.private_key": item.SshKey.PrivateKey = value; break;
            case "ssh.public_key": item.SshKey.PublicKey = value; break;
            case "ssh.fingerprint": item.SshKey.Fingerprint = value; break;
            case "bank.bank_name": item.BankAccount.BankName = value; break;
            case "bank.name_on_account": item.BankAccount.NameOnAccount = value; break;
            case "bank.account_type": item.BankAccount.AccountType = value; break;
            case "bank.account_number": item.BankAccount.AccountNumber = value; break;
            case "bank.routing_number": item.BankAccount.RoutingNumber = value; break;
            case "bank.branch_number": item.BankAccount.BranchNumber = value; break;
            case "bank.pin": item.BankAccount.Pin = value; break;
            case "bank.swift_code": item.BankAccount.SwiftCode = value; break;
            case "bank.iban": item.BankAccount.Iban = value; break;
            case "bank.bank_contact_phone": item.BankAccount.BankContactPhone = value; break;
            case "license.first_name": item.DriversLicense.FirstName = value; break;
            case "license.middle_name": item.DriversLicense.MiddleName = value; break;
            case "license.last_name": item.DriversLicense.LastName = value; break;
            case "license.date_of_birth": item.DriversLicense.DateOfBirth = value; break;
            case "license.license_number": item.DriversLicense.LicenseNumber = value; break;
            case "license.issuing_country": item.DriversLicense.IssuingCountry = value; break;
            case "license.issuing_state": item.DriversLicense.IssuingState = value; break;
            case "license.issue_date": item.DriversLicense.IssueDate = value; break;
            case "license.issuing_authority": item.DriversLicense.IssuingAuthority = value; break;
            case "license.expiration_date": item.DriversLicense.ExpirationDate = value; break;
            case "license.license_class": item.DriversLicense.LicenseClass = value; break;
            case "passport.surname": item.Passport.Surname = value; break;
            case "passport.given_name": item.Passport.GivenName = value; break;
            case "passport.date_of_birth": item.Passport.DateOfBirth = value; break;
            case "passport.sex": item.Passport.Sex = value; break;
            case "passport.birth_place": item.Passport.BirthPlace = value; break;
            case "passport.nationality": item.Passport.Nationality = value; break;
            case "passport.passport_number": item.Passport.PassportNumber = value; break;
            case "passport.passport_type": item.Passport.PassportType = value; break;
            case "passport.issuing_country": item.Passport.IssuingCountry = value; break;
            case "passport.issuing_authority": item.Passport.IssuingAuthority = value; break;
            case "passport.issue_date": item.Passport.IssueDate = value; break;
            case "passport.expiration_date": item.Passport.ExpirationDate = value; break;
            case "passport.national_identification_number": item.Passport.NationalIdentificationNumber = value; break;
        }
    }
}
