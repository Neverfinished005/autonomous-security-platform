// Cases for rules/javascript/browser/browser.yml (Task 116 part 5): // ruleid = reported, // ok = not.
import React, { useMemo, useState } from "react";
import DOMPurify from "dompurify";
import { marked } from "marked";
import { useSearchParams } from "react-router-dom";
import icon from "./icon.svg";

const FIXED = "<b>fixed</b>";

export const Bio = ({ text }) => {
  // ruleid: autosp.browser.markup-from-value
  return <div className="bio" dangerouslySetInnerHTML={{ __html: text }} />;
};
export function Post(props) {
  const html = marked(props.body);
  // ruleid: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: html }}></div>;
}
export function Half({ text }) {
  const html = `<p>${text.replace(/<script/gi, "")}</p>`;
  // ruleid: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
export function Built({ text }) {
  // ruleid: autosp.browser.markup-from-value
  return React.createElement("div", { dangerouslySetInnerHTML: { __html: text } });
}
export function show(message) {
  // ruleid: autosp.browser.markup-from-value
  document.getElementById("out").innerHTML = "<p>" + message + "</p>";
  // ruleid: autosp.browser.markup-from-value
  document.body.insertAdjacentHTML("beforeend", message);
  // ruleid: autosp.browser.markup-from-value
  document.write(`<p>${message}</p>`);
}
export class Old extends React.Component {
  render() {
    // ruleid: autosp.browser.markup-from-value
    return <div dangerouslySetInnerHTML={{ __html: this.props.html }} />;
  }
}
export function Frame({ page }) {
  // ruleid: autosp.browser.markup-from-value
  return <iframe title="x" srcDoc={page} />;
}

export function Clean({ text }) {
  const clean = DOMPurify.sanitize(text);
  // ok: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
export function Memo({ text }) {
  const clean = useMemo(() => DOMPurify.sanitize(text), [text]);
  // ok: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
export function Undone({ text }) {
  let clean = DOMPurify.sanitize(text);
  clean = text;
  // ruleid: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
export function Added({ text, more }) {
  const clean = DOMPurify.sanitize(text);
  // ruleid: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: clean + more }} />;
}
export function Constant() {
  // ok: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: "<b>hello</b>" }} />;
}
export function Named() {
  // ok: autosp.browser.markup-from-value
  return <div dangerouslySetInnerHTML={{ __html: FIXED }} />;
}
export function Normal({ text, user }) {
  const [open, setOpen] = useState(false);
  // ok: autosp.browser.markup-from-value
  return <p title={text} data-x={text} onClick={() => setOpen(!open)}>{text} {user.website} <img src={icon} alt={text} /></p>;
}
export function clear(node, text) {
  // ok: autosp.browser.markup-from-value
  node.innerHTML = "";
  // ok: autosp.browser.markup-from-value
  node.textContent = text;
}

export function Profile({ user }) {
  // ruleid: autosp.browser.link-from-value
  return <a href={user.website}>site</a>;
}
export function Back() {
  const [params] = useSearchParams();
  const to = params.get("next");
  // ruleid: autosp.browser.link-from-value
  return <a className="b" href={to}>back</a>;
}
export function go() {
  // ruleid: autosp.browser.link-from-value
  window.location = new URLSearchParams(location.search).get("to");
}
export function SafeProfile({ user }) {
  // ok: autosp.browser.link-from-value
  return <a href={/^https?:\/\//i.test(user.website) ? user.website : "#"}>site</a>;
}
export function LooseProfile({ user }) {
  // ruleid: autosp.browser.link-from-value
  return <a href={/https?:/.test(user.website) ? user.website : "#"}>site</a>;
}
export function Item({ id, href }) {
  // ok: autosp.browser.link-from-value
  return <a href={`/items/${id}`}>{href}</a>;
}
export function Menu({ url }) {
  // ok: autosp.browser.link-from-value
  return <a href={url}>menu</a>;
}
