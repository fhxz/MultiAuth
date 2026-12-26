/*
 * Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
 *
 * Permission is hereby granted, free of charge, to any person obtaining 
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be 
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, 
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND 
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

// Adapted from BearSSL src/symcipher/aes_ct.c: wire indices, not plaintext.
// https://www.bearssl.org/gitweb/?p=BearSSL;a=blob;f=src/symcipher/aes_ct.c
#pragma once
#include "boolean.h"
namespace tlscrypto {
inline Bits aes_sbox(BooleanBuilder& b, Bits q) {

    /*
     * This S-box implementation is a straightforward translation of
     * the circuit described by Boyar and Peralta in "A new
     * combinational logic minimization technique with applications
     * to cryptology" (https://eprint.iacr.org/2009/191.pdf).
     *
     * Note that variables x* (input) and s* (output) are numbered
     * in "reverse" order (x0 is the high bit, x7 is the low bit).
     */

    int x0, x1, x2, x3, x4, x5, x6, x7;
    int y1, y2, y3, y4, y5, y6, y7, y8, y9;
    int y10, y11, y12, y13, y14, y15, y16, y17, y18, y19;
    int y20, y21;
    int z0, z1, z2, z3, z4, z5, z6, z7, z8, z9;
    int z10, z11, z12, z13, z14, z15, z16, z17;
    int t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
    int t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
    int t20, t21, t22, t23, t24, t25, t26, t27, t28, t29;
    int t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
    int t40, t41, t42, t43, t44, t45, t46, t47, t48, t49;
    int t50, t51, t52, t53, t54, t55, t56, t57, t58, t59;
    int t60, t61, t62, t63, t64, t65, t66, t67;
    int s0, s1, s2, s3, s4, s5, s6, s7;

    x0 = q[7];
    x1 = q[6];
    x2 = q[5];
    x3 = q[4];
    x4 = q[3];
    x5 = q[2];
    x6 = q[1];
    x7 = q[0];

    /*
     * Top linear transformation.
     */
    y14 = b.x(x3, x5);
    y13 = b.x(x0, x6);
    y9 = b.x(x0, x3);
    y8 = b.x(x0, x5);
    t0 = b.x(x1, x2);
    y1 = b.x(t0, x7);
    y4 = b.x(y1, x3);
    y12 = b.x(y13, y14);
    y2 = b.x(y1, x0);
    y5 = b.x(y1, x6);
    y3 = b.x(y5, y8);
    t1 = b.x(x4, y12);
    y15 = b.x(t1, x5);
    y20 = b.x(t1, x1);
    y6 = b.x(y15, x7);
    y10 = b.x(y15, t0);
    y11 = b.x(y20, y9);
    y7 = b.x(x7, y11);
    y17 = b.x(y10, y11);
    y19 = b.x(y10, y8);
    y16 = b.x(t0, y11);
    y21 = b.x(y13, y16);
    y18 = b.x(x0, y16);

    /*
     * Non-linear section.
     */
    t2 = b.and_(y12, y15);
    t3 = b.and_(y3, y6);
    t4 = b.x(t3, t2);
    t5 = b.and_(y4, x7);
    t6 = b.x(t5, t2);
    t7 = b.and_(y13, y16);
    t8 = b.and_(y5, y1);
    t9 = b.x(t8, t7);
    t10 = b.and_(y2, y7);
    t11 = b.x(t10, t7);
    t12 = b.and_(y9, y11);
    t13 = b.and_(y14, y17);
    t14 = b.x(t13, t12);
    t15 = b.and_(y8, y10);
    t16 = b.x(t15, t12);
    t17 = b.x(t4, t14);
    t18 = b.x(t6, t16);
    t19 = b.x(t9, t14);
    t20 = b.x(t11, t16);
    t21 = b.x(t17, y20);
    t22 = b.x(t18, y19);
    t23 = b.x(t19, y21);
    t24 = b.x(t20, y18);

    t25 = b.x(t21, t22);
    t26 = b.and_(t21, t23);
    t27 = b.x(t24, t26);
    t28 = b.and_(t25, t27);
    t29 = b.x(t28, t22);
    t30 = b.x(t23, t24);
    t31 = b.x(t22, t26);
    t32 = b.and_(t31, t30);
    t33 = b.x(t32, t24);
    t34 = b.x(t23, t33);
    t35 = b.x(t27, t33);
    t36 = b.and_(t24, t35);
    t37 = b.x(t36, t34);
    t38 = b.x(t27, t36);
    t39 = b.and_(t29, t38);
    t40 = b.x(t25, t39);

    t41 = b.x(t40, t37);
    t42 = b.x(t29, t33);
    t43 = b.x(t29, t40);
    t44 = b.x(t33, t37);
    t45 = b.x(t42, t41);
    z0 = b.and_(t44, y15);
    z1 = b.and_(t37, y6);
    z2 = b.and_(t33, x7);
    z3 = b.and_(t43, y16);
    z4 = b.and_(t40, y1);
    z5 = b.and_(t29, y7);
    z6 = b.and_(t42, y11);
    z7 = b.and_(t45, y17);
    z8 = b.and_(t41, y10);
    z9 = b.and_(t44, y12);
    z10 = b.and_(t37, y3);
    z11 = b.and_(t33, y4);
    z12 = b.and_(t43, y13);
    z13 = b.and_(t40, y5);
    z14 = b.and_(t29, y2);
    z15 = b.and_(t42, y9);
    z16 = b.and_(t45, y14);
    z17 = b.and_(t41, y8);

    /*
     * Bottom linear transformation.
     */
    t46 = b.x(z15, z16);
    t47 = b.x(z10, z11);
    t48 = b.x(z5, z13);
    t49 = b.x(z9, z10);
    t50 = b.x(z2, z12);
    t51 = b.x(z2, z5);
    t52 = b.x(z7, z8);
    t53 = b.x(z0, z3);
    t54 = b.x(z6, z7);
    t55 = b.x(z16, z17);
    t56 = b.x(z12, t48);
    t57 = b.x(t50, t53);
    t58 = b.x(z4, t46);
    t59 = b.x(z3, t54);
    t60 = b.x(t46, t57);
    t61 = b.x(z14, t57);
    t62 = b.x(t52, t58);
    t63 = b.x(t49, t58);
    t64 = b.x(z4, t59);
    t65 = b.x(t61, t62);
    t66 = b.x(z1, t63);
    s0 = b.x(t59, t63);
    s6 = b.x(t56, b.inv(t62));
    s7 = b.x(t48, b.inv(t60));
    t67 = b.x(t64, t65);
    s3 = b.x(t53, t66);
    s4 = b.x(t51, t66);
    s5 = b.x(t47, t65);
    s1 = b.x(t64, b.inv(s3));
    s2 = b.x(t55, b.inv(t67));

    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
    return q;
}
}
