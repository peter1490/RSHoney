<%@ page session="false" pageEncoding="UTF-8" contentType="text/html; charset=UTF-8" %>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Products | @@SHORT_NAME@@ Portal</title>
<link rel="stylesheet" href="${pageContext.request.contextPath}/css/site.css">
<link rel="icon" href="${pageContext.request.contextPath}/favicon.ico">
</head>
<body>
<header class="top">
  <a class="brand" href="${pageContext.request.contextPath}/">@@SHORT_NAME@@ Portal</a>
  <nav><a href="${pageContext.request.contextPath}/">Home</a> <a href="${pageContext.request.contextPath}/about.html">About</a> <a href="${pageContext.request.contextPath}/contact.html">Contact</a></nav>
</header>
<main>
<h1>Products</h1>
<table class="prices">
  <tr><th>Code</th><th>Product</th><th>Pack</th><th>Price (EUR)</th></tr>
  <tr><td>CF-101</td><td>Arabica Supremo</td><td>1 kg</td><td>18.40</td></tr>
  <tr><td>CF-102</td><td>Robusta Intenso</td><td>1 kg</td><td>12.90</td></tr>
  <tr><td>TE-201</td><td>Assam Breakfast</td><td>500 g</td><td>9.75</td></tr>
  <tr><td>TE-214</td><td>Sencha Kyoto</td><td>250 g</td><td>12.10</td></tr>
  <tr><td>DG-305</td><td>Dried Mango</td><td>2 kg</td><td>21.30</td></tr>
  <tr><td>DG-311</td><td>Roasted Cashews</td><td>5 kg</td><td>46.80</td></tr>
</table>
<p>Prices exclude delivery. Account holders see contract prices after signing in.</p>
</main>
<footer>&copy; @@ORGANISATION@@ &middot; @@CITY@@</footer>
</body>
</html>
