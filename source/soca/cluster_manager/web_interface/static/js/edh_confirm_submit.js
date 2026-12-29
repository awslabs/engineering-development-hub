/* Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
   SPDX-License-Identifier: Apache-2.0 */

/* Confirmation prompt for a one-click destructive submit.
 *
 * Markup contract: put the already-translated question on the form.
 *   <form method="post" data-confirm="Remove alex from engineering?">
 *
 * Use where a row carries its own action button and a separate "I am sure"
 * checkbox has nowhere to live. A form without data-confirm is untouched.
 */
(function () {
    if (window.__edhConfirmSubmitLoaded) { return; }
    window.__edhConfirmSubmitLoaded = true;

    function bind() {
        document.querySelectorAll("form[data-confirm]").forEach(function (form) {
            if (form.__edhConfirmBound) { return; }
            form.__edhConfirmBound = true;
            form.addEventListener("submit", function (event) {
                if (!window.confirm(form.dataset.confirm)) {
                    event.preventDefault();
                }
            });
        });
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", bind);
    } else {
        bind();
    }
})();
