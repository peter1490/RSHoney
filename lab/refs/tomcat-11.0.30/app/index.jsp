<%@ page session="false" pageEncoding="UTF-8" contentType="text/html; charset=UTF-8" %>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Home | @@SHORT_NAME@@ Portal</title>
<link rel="stylesheet" href="${pageContext.request.contextPath}/css/site.css">
<link rel="icon" href="${pageContext.request.contextPath}/favicon.ico">
</head>
<body>
<header class="top">
  <a class="brand" href="${pageContext.request.contextPath}/"><img src="${pageContext.request.contextPath}/img/logo.svg" alt="@@SHORT_NAME@@" width="40" height="40"> @@SHORT_NAME@@ Portal</a>
  <nav><a href="${pageContext.request.contextPath}/">Home</a> <a href="${pageContext.request.contextPath}/products.jsp">Products</a> <a href="${pageContext.request.contextPath}/about.html">About</a> <a href="${pageContext.request.contextPath}/contact.html">Contact</a> <a href="${pageContext.request.contextPath}/account/orders.jsp">My orders</a></nav>
</header>
<main>
<h1>Trade customer portal</h1>
<p class="lead">@@TAGLINE@@.</p>
<p>Product availability, price lists and order status for account holders. Sign in to see your orders.</p>
<p>Questions? Call @@PHONE@@ or write to <a href="mailto:@@EMAIL@@">@@EMAIL@@</a>.</p>
</main>
<footer>&copy; @@ORGANISATION@@ &middot; @@CITY@@ &middot; <a href="mailto:@@EMAIL@@">@@EMAIL@@</a></footer>
<script src="${pageContext.request.contextPath}/js/site.js"></script>
</body>
</html>
