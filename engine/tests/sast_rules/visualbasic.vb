' Original test sample for the Visual Basic rules.
Imports System.Data.SqlClient

Public Class Sample
    Sub Demo(userName As String, req As Object)
        ' // ruleid: nervve.vb.sql-built-by-concatenation
        Dim c1 As New SqlCommand("SELECT * FROM users WHERE name = '" & userName & "'", conn)
        ' // ok: nervve.vb.sql-built-by-concatenation
        Dim c2 As New SqlCommand("SELECT * FROM users WHERE name = @n", conn)
        ' Dim c3 As New SqlCommand("SELECT * FROM t WHERE a = '" & userName & "'", conn)

        ' // ruleid: nervve.vb.command-from-text
        Process.Start("cmd.exe", "/c " & userName)
        ' // ok: nervve.vb.command-from-text
        Process.Start("notepad.exe")

        ' // ruleid: nervve.vb.unsafe-deserialiser
        Dim f As New BinaryFormatter()

        ' // ruleid: nervve.vb.xml-external-entities-enabled
        settings.DtdProcessing = DtdProcessing.Parse

        ' // ruleid: nervve.vb.tls-checks-disabled
        ServicePointManager.ServerCertificateValidationCallback = Function(s, c, ch, e) True

        ' // ruleid: nervve.vb.weak-hash-or-cipher
        Dim h = New MD5CryptoServiceProvider()

        ' // ruleid: nervve.vb.credential-in-source
        Dim dbPassword As String = "Sup3rSecret"
        ' // ok: nervve.vb.credential-in-source
        Dim dbPassword2 As String = GetSecret("db")

        ' // ruleid: nervve.vb.request-value-to-page-or-redirect
        Response.Write(Request.QueryString("name"))
        ' // ok: nervve.vb.request-value-to-page-or-redirect
        Response.Write(HttpUtility.HtmlEncode(Request.QueryString("name")))

        ' // ruleid: nervve.vb.file-path-from-request
        Dim t = File.ReadAllText(Server.MapPath("~/docs/" & Request("file")))

        ' // ruleid: nervve.vb.cookie-without-protection
        cookie.HttpOnly = False

        ' // ruleid: nervve.vb.sensitive-value-logged
        Console.WriteLine("login with password " & password)
    End Sub
End Class

Sub Legacy()
' // ruleid: nervve.vb.error-handling-switched-off
On Error Resume Next
' // ruleid: nervve.vb.dynamic-code-execution
Execute userCode
' // ruleid: nervve.vb.script-host-object-created
Set sh = CreateObject("WScript.Shell")
End Sub
