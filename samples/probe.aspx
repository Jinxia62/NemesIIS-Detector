<%@ Page Language="VB" %>
<%
    Dim v As Boolean = False
    Dim ok As Boolean = AppContext.TryGetSwitch("Switch.System.IO.UseLegacyPathHandling", v)
    Response.Write("SwitchFound=" & ok.ToString())
    Response.Write("|UseLegacyPathHandling=" & v.ToString())
    Response.Write("|TargetFramework=" & HttpRuntime.TargetFramework.ToString())
    Response.Write("|Path=" & Request.Path)
    Response.Write("|FilePath=" & Request.FilePath)
    Response.Write("|HasColon=" & Request.Path.Contains(":").ToString())
%>
