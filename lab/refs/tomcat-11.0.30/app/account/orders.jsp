<%@ page pageEncoding="UTF-8" contentType="text/html; charset=UTF-8" %>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>My orders | @@SHORT_NAME@@ Portal</title>
<link rel="stylesheet" href="${pageContext.request.contextPath}/css/site.css">
</head>
<body>
<header class="top"><a class="brand" href="${pageContext.request.contextPath}/">@@SHORT_NAME@@ Portal</a></header>
<main>
<h1>Orders for ${pageContext.request.userPrincipal.name}</h1>
<table class="prices">
  <tr><th>Order</th><th>Placed</th><th>Status</th><th>Total (EUR)</th></tr>
  <tr><td>SO-40112</td><td>2026-02-27</td><td>Delivered</td><td>412.60</td></tr>
  <tr><td>SO-40388</td><td>2026-03-09</td><td>Dispatched</td><td>188.20</td></tr>
  <tr><td>SO-40451</td><td>2026-03-12</td><td>Picking</td><td>96.00</td></tr>
</table>
</main>
<footer>&copy; @@ORGANISATION@@</footer>
</body>
</html>
