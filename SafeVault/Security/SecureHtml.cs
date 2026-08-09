using System.Net;
using System.Text;

namespace SafeVault.Security;

/// <summary>
/// Encodes user-generated content for safe HTML output (XSS mitigation).
/// Prefer this over embedding raw strings into markup.
/// </summary>
public static class SecureHtml
{
    /// <summary>
    /// HTML-encodes text for placement in element body content.
    /// </summary>
    public static string Encode(string? value) =>
        string.IsNullOrEmpty(value) ? string.Empty : WebUtility.HtmlEncode(value);

    /// <summary>
    /// Encodes a value for use inside an HTML attribute.
    /// </summary>
    public static string EncodeAttribute(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        // HtmlEncode covers & < > " ; also neutralize single quotes used in attributes
        return WebUtility.HtmlEncode(value).Replace("'", "&#39;", StringComparison.Ordinal);
    }

    /// <summary>
    /// Builds a simple HTML fragment with all dynamic parts encoded.
    /// </summary>
    public static string FormatUserCard(string username, string email)
    {
        var sb = new StringBuilder();
        sb.Append("<div class=\"user-card\" data-user=\"");
        sb.Append(EncodeAttribute(username));
        sb.Append("\"><span class=\"name\">");
        sb.Append(Encode(username));
        sb.Append("</span> &lt;");
        sb.Append(Encode(email));
        sb.Append("&gt;</div>");
        return sb.ToString();
    }
}
