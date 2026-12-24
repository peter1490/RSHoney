<%@ page session="false" pageEncoding="UTF-8" contentType="text/html; charset=UTF-8" %>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sign in failed | @@SHORT_NAME@@ Portal</title>
<link rel="stylesheet" href="${pageContext.request.contextPath}/css/site.css">
<link rel="icon" href="${pageContext.request.contextPath}/favicon.ico">
</head>
<body>
<header class="top"><a class="brand" href="${pageContext.request.contextPath}/">@@SHORT_NAME@@ Portal</a></header>
<main>
<h1>Sign in</h1>
<p class="error">Invalid user name or password.</p>
<form method="post" action="${pageContext.request.contextPath}/j_security_check">
  <label>User name <input name="j_username" type="text" autocomplete="username"></label>
  <label>Password <input name="j_password" type="password" autocomplete="current-password"></label>
  <button type="submit">Sign in</button>
</form>
<p>Forgotten your password? Call @@PHONE@@.</p>
</main>
<footer>&copy; @@ORGANISATION@@</footer>
</body>
</html>
