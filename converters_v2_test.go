// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestExpressionConvertV2(t *testing.T) {
	now := time.Now()
	syms := &datalog.SymbolTable{}

	testCases := []struct {
		Desc     string
		Input    datalog.Expression
		Expected *pb.Expression
	}{
		{
			Desc: "date comparison after",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(1)},
				datalog.Value{ID: datalog.Date(now.Unix())},
				datalog.BinaryOp{BinaryOpFunc: datalog.GreaterOrEqual{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 1}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Date{Date: uint64(now.Unix())}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_GreaterOrEqual.Enum()}}},
				},
			},
		},
		{
			Desc: "date comparison before",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(2)},
				datalog.Value{ID: datalog.Date(123456789)},
				datalog.BinaryOp{BinaryOpFunc: datalog.LessOrEqual{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 2}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Date{Date: uint64(123456789)}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_LessOrEqual.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison equal",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(3)},
				datalog.Value{ID: datalog.Integer(42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Equal{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 3}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 42}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Equal.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison larger",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(4)},
				datalog.Value{ID: datalog.Integer(-42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.GreaterThan{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 4}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: -42}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_GreaterThan.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison larger or equal",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(5)},
				datalog.Value{ID: datalog.Integer(43)},
				datalog.BinaryOp{BinaryOpFunc: datalog.GreaterOrEqual{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 5}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 43}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_GreaterOrEqual.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison lower",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(6)},
				datalog.Value{ID: datalog.Integer(0)},
				datalog.BinaryOp{BinaryOpFunc: datalog.LessThan{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 6}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 0}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_LessThan.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison lower or equal",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(7)},
				datalog.Value{ID: datalog.Integer(math.MaxInt64)},
				datalog.BinaryOp{BinaryOpFunc: datalog.LessOrEqual{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 7}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: math.MaxInt64}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_LessOrEqual.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{datalog.Integer(1), datalog.Integer(2), datalog.Integer(3)}},
				datalog.Value{ID: datalog.Variable(8)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_Integer{Integer: 1}},
						{Content: &pb.Term_Integer{Integer: 2}},
						{Content: &pb.Term_Integer{Integer: 3}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 8}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
				},
			},
		},
		{
			Desc: "int comparison not in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{datalog.Integer(1), datalog.Integer(2), datalog.Integer(3)}},
				datalog.Value{ID: datalog.Variable(9)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
				datalog.UnaryOp{UnaryOpFunc: datalog.Negate{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_Integer{Integer: 1}},
						{Content: &pb.Term_Integer{Integer: 2}},
						{Content: &pb.Term_Integer{Integer: 3}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 9}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
					{Content: &pb.Op_Unary{Unary: &pb.OpUnary{Kind: pb.OpUnary_Negate.Enum()}}},
				},
			},
		},

		{
			Desc: "string comparison equal",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(10)},
				datalog.Value{ID: syms.Insert("abcd")},
				datalog.BinaryOp{BinaryOpFunc: datalog.Equal{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 10}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_String_{String_: syms.Index("abcd")}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Equal.Enum()}}},
				},
			},
		},
		{
			Desc: "string comparison prefix",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(11)},
				datalog.Value{ID: syms.Insert("abcd")},
				datalog.BinaryOp{BinaryOpFunc: datalog.Prefix{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 11}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_String_{String_: syms.Index("abcd")}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Prefix.Enum()}}},
				},
			},
		},
		{
			Desc: "string comparison suffix",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(12)},
				datalog.Value{ID: syms.Insert("abcd")},
				datalog.BinaryOp{BinaryOpFunc: datalog.Suffix{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 12}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_String_{String_: syms.Index("abcd")}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Suffix.Enum()}}},
				},
			},
		},
		{
			Desc: "string comparison in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")}},
				datalog.Value{ID: datalog.Variable(13)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_String_{String_: syms.Index("a")}},
						{Content: &pb.Term_String_{String_: syms.Index("b")}},
						{Content: &pb.Term_String_{String_: syms.Index("c")}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 13}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
				},
			},
		},
		{
			Desc: "string comparison not in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")}},
				datalog.Value{ID: datalog.Variable(14)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
				datalog.UnaryOp{UnaryOpFunc: datalog.Negate{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_String_{String_: syms.Index("a")}},
						{Content: &pb.Term_String_{String_: syms.Index("b")}},
						{Content: &pb.Term_String_{String_: syms.Index("c")}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 14}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
					{Content: &pb.Op_Unary{Unary: &pb.OpUnary{Kind: pb.OpUnary_Negate.Enum()}}},
				},
			},
		},
		{
			Desc: "string regexp",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(15)},
				datalog.Value{ID: syms.Insert("abcd")},
				datalog.BinaryOp{BinaryOpFunc: datalog.Regex{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 15}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_String_{String_: syms.Index("abcd")}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Regex.Enum()}}},
				},
			},
		},
		{
			Desc: "bytes equal",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(16)},
				datalog.Value{ID: datalog.Bytes("abcd")},
				datalog.BinaryOp{BinaryOpFunc: datalog.Equal{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 16}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Bytes{Bytes: []byte("abcd")}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Equal.Enum()}}},
				},
			},
		},
		{
			Desc: "bytes in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{datalog.Bytes("a"), datalog.Bytes("b"), datalog.Bytes("c")}},
				datalog.Value{ID: datalog.Variable(17)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_Bytes{Bytes: []byte("a")}},
						{Content: &pb.Term_Bytes{Bytes: []byte("b")}},
						{Content: &pb.Term_Bytes{Bytes: []byte("c")}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 17}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
				},
			},
		},
		{
			Desc: "bytes not in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{datalog.Bytes("a"), datalog.Bytes("b"), datalog.Bytes("c")}},
				datalog.Value{ID: datalog.Variable(18)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
				datalog.UnaryOp{UnaryOpFunc: datalog.Negate{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_Bytes{Bytes: []byte("a")}},
						{Content: &pb.Term_Bytes{Bytes: []byte("b")}},
						{Content: &pb.Term_Bytes{Bytes: []byte("c")}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 18}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
					{Content: &pb.Op_Unary{Unary: &pb.OpUnary{Kind: pb.OpUnary_Negate.Enum()}}},
				},
			},
		},
		{
			Desc: "symbols in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{datalog.String(1), datalog.String(2), datalog.String(3)}},
				datalog.Value{ID: datalog.Variable(19)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_String_{String_: 1}},
						{Content: &pb.Term_String_{String_: 2}},
						{Content: &pb.Term_String_{String_: 3}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 19}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
				},
			},
		},
		{
			Desc: "symbols not in",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Set{datalog.String(1), datalog.String(2), datalog.String(3)}},
				datalog.Value{ID: datalog.Variable(20)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}},
				datalog.UnaryOp{UnaryOpFunc: datalog.Negate{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_String_{String_: 1}},
						{Content: &pb.Term_String_{String_: 2}},
						{Content: &pb.Term_String_{String_: 3}},
					}}}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 20}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Contains.Enum()}}},
					{Content: &pb.Op_Unary{Unary: &pb.OpUnary{Kind: pb.OpUnary_Negate.Enum()}}},
				},
			},
		},
		{
			Desc: "add",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(21)},
				datalog.Value{ID: datalog.Integer(42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Add{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 21}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 42}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Add.Enum()}}},
				},
			},
		},
		{
			Desc: "sub",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(22)},
				datalog.Value{ID: datalog.Integer(42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Sub{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 22}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 42}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Sub.Enum()}}},
				},
			},
		},
		{
			Desc: "mul",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(23)},
				datalog.Value{ID: datalog.Integer(42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Mul{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 23}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 42}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Mul.Enum()}}},
				},
			},
		},
		{
			Desc: "div",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(24)},
				datalog.Value{ID: datalog.Integer(42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Div{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 24}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 42}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Div.Enum()}}},
				},
			},
		},
		{
			Desc: "and",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(25)},
				datalog.Value{ID: datalog.Bool(true)},
				datalog.BinaryOp{BinaryOpFunc: datalog.And{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 25}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Bool{Bool: true}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_And.Enum()}}},
				},
			},
		},
		{
			Desc: "or",
			Input: datalog.Expression{
				datalog.Value{ID: datalog.Variable(26)},
				datalog.Value{ID: datalog.Bool(true)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Or{}},
			},
			Expected: &pb.Expression{
				Ops: []*pb.Op{
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 26}}}},
					{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Bool{Bool: true}}}},
					{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Or.Enum()}}},
				},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.Desc, func(t *testing.T) {
			out, err := tokenExpressionToProtoExpressionV2(testCase.Input)
			require.NoError(t, err)

			require.Equal(t, testCase.Expected, out)

			dlout, err := protoExpressionToTokenExpressionV2(out)
			require.NoError(t, err)
			require.Equal(t, testCase.Input, dlout)
		})
	}
}

func TestRuleConvertV2(t *testing.T) {
	now := time.Now()
	syms := &datalog.SymbolTable{}

	in := &datalog.Rule{
		Head: datalog.Predicate{
			Name:  datalog.String(42),
			Terms: []datalog.Term{datalog.Integer(1), syms.Insert("id_1")},
		},
		Body: []datalog.Predicate{
			{
				Name:  datalog.String(43),
				Terms: []datalog.Term{datalog.String(2), datalog.Date(now.Unix())},
			}, {
				Name:  datalog.String(44),
				Terms: []datalog.Term{datalog.Bytes([]byte("abcd"))},
			},
		},
		Expressions: []datalog.Expression{
			{
				datalog.Value{ID: datalog.Variable(9)},
				datalog.Value{ID: datalog.Integer(42)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Equal{}},
			},
			{
				datalog.Value{ID: datalog.Variable(99)},
				datalog.Value{ID: syms.Insert("abcd")},
				datalog.BinaryOp{BinaryOpFunc: datalog.Prefix{}},
			},
		},
	}

	name1 := uint64(42)
	name2 := uint64(43)
	name3 := uint64(44)
	expectedPbRule := &pb.Rule{
		Head: &pb.Predicate{Name: &name1, Terms: []*pb.Term{
			{Content: &pb.Term_Integer{Integer: 1}},
			{Content: &pb.Term_String_{String_: syms.Index("id_1")}},
		}},
		Body: []*pb.Predicate{
			{
				Name: &name2,
				Terms: []*pb.Term{
					{Content: &pb.Term_String_{String_: 2}},
					{Content: &pb.Term_Date{Date: uint64(now.Unix())}},
				},
			},
			{
				Name: &name3,
				Terms: []*pb.Term{
					{Content: &pb.Term_Bytes{Bytes: []byte("abcd")}},
				},
			},
		},
		Expressions: []*pb.Expression{
			{Ops: []*pb.Op{
				{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 9}}}},
				{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 42}}}},
				{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Equal.Enum()}}},
			}},
			{Ops: []*pb.Op{
				{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: 99}}}},
				{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_String_{String_: syms.Index("abcd")}}}},
				{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Prefix.Enum()}}},
			}},
		},
	}

	pbRule, err := tokenRuleToProtoRuleV2(*in)
	require.NoError(t, err)
	require.Equal(t, expectedPbRule, pbRule)
	out, err := protoRuleToTokenRuleV2(pbRule)
	require.NoError(t, err)
	require.Equal(t, in, out)
}

func TestFactConvertV2(t *testing.T) {
	now := time.Now()
	syms := &datalog.SymbolTable{}

	in := &datalog.Fact{Predicate: datalog.Predicate{
		Name: datalog.String(42),
		Terms: []datalog.Term{
			datalog.String(1),
			datalog.Integer(2),
			datalog.Variable(3),
			datalog.Bytes([]byte("bytes")),
			syms.Insert("abcd"),
			datalog.Date(now.Unix()),
			datalog.Bool(true),
			datalog.Set{
				syms.Insert("abc"),
				syms.Insert("def"),
			},
		},
	}}

	name1 := uint64(42)
	expectedPbFact := &pb.Fact{Predicate: &pb.Predicate{
		Name: &name1,
		Terms: []*pb.Term{
			{Content: &pb.Term_String_{String_: 1}},
			{Content: &pb.Term_Integer{Integer: 2}},
			{Content: &pb.Term_Variable{Variable: 3}},
			{Content: &pb.Term_Bytes{Bytes: []byte("bytes")}},
			{Content: &pb.Term_String_{String_: syms.Index("abcd")}},
			{Content: &pb.Term_Date{Date: uint64(now.Unix())}},
			{Content: &pb.Term_Bool{Bool: true}},
			{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
				{Content: &pb.Term_String_{String_: syms.Index("abc")}},
				{Content: &pb.Term_String_{String_: syms.Index("def")}},
			}}}},
		},
	}}

	pbFact, err := tokenFactToProtoFactV2(*in)
	require.NoError(t, err)
	require.Equal(t, expectedPbFact, pbFact)

	out, err := protoFactToTokenFactV2(pbFact)
	require.NoError(t, err)
	require.Equal(t, in, out)
}

func TestConvertInvalTermsets(t *testing.T) {
	syms := &datalog.SymbolTable{}

	tokenTestCases := []struct {
		desc string
		in   datalog.Set
	}{
		{
			desc: "mixed element types",
			in: datalog.Set{
				syms.Insert("abc"),
				datalog.Integer(1),
			},
		},
		{
			desc: "set with variables",
			in: datalog.Set{
				datalog.Variable(0),
				datalog.Variable(1),
			},
		},
		{
			desc: "set with sub sets",
			in: datalog.Set{
				datalog.Set{
					syms.Insert("abc"),
					syms.Insert("def"),
				},
			},
		},
	}

	protoTestCases := []struct {
		desc string
		in   *pb.Term
	}{
		{
			desc: "mixed element types",
			in: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{
				Set: []*pb.Term{
					{Content: &pb.Term_String_{String_: syms.Index("abc")}},
					{Content: &pb.Term_Integer{Integer: 0}},
				},
			}}},
		},
		{
			desc: "set with variables",
			in: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{
				Set: []*pb.Term{
					{Content: &pb.Term_Variable{Variable: 1}},
				},
			}}},
		},
		{
			desc: "set with sub sets",
			in: &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{
				Set: []*pb.Term{
					{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
						{Content: &pb.Term_String_{String_: syms.Index("abc")}},
					}}}},
				},
			}}},
		},
	}

	for _, tc := range tokenTestCases {
		t.Run(tc.desc, func(t *testing.T) {
			_, err := tokenIDToProtoIDV2(tc.in)
			require.Error(t, err)
		})
	}

	for _, tc := range protoTestCases {
		t.Run(tc.desc, func(t *testing.T) {
			_, err := protoIDToTokenIDV2(tc.in)
			require.Error(t, err)
		})
	}
}

func TestBlockConvertV2(t *testing.T) {
	syms := &datalog.SymbolTable{}

	predicate := datalog.Predicate{
		Name:  datalog.String(12),
		Terms: []datalog.Term{syms.Insert("abcd")},
	}

	name1 := uint64(12)
	pbPredicate := &pb.Predicate{
		Name:  &name1,
		Terms: []*pb.Term{{Content: &pb.Term_String_{String_: syms.Index("abcd")}}},
	}

	rule := &datalog.Rule{
		Head: predicate,
		Body: []datalog.Predicate{predicate},
		Expressions: []datalog.Expression{
			{
				datalog.Value{ID: datalog.Variable(datalog.OFFSET + 13)},
				datalog.Value{ID: datalog.Integer(1234)},
				datalog.BinaryOp{BinaryOpFunc: datalog.Equal{}},
			},
		},
	}

	pbRule := &pb.Rule{
		Head: pbPredicate,
		Body: []*pb.Predicate{pbPredicate},
		Expressions: []*pb.Expression{
			{Ops: []*pb.Op{
				{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Variable{Variable: uint32(datalog.OFFSET + 13)}}}},
				{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Integer{Integer: 1234}}}},
				{Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_Equal.Enum()}}},
			}},
		},
	}

	in := &Block{
		symbols: &datalog.SymbolTable{"a", "b", "c", "d"},
		facts:   &datalog.FactSet{datalog.Fact{Predicate: predicate}},
		rules:   []datalog.Rule{*rule},
		checks:  []datalog.Check{{Queries: []datalog.Rule{*rule}}},
		context: "context",
		version: 3,
	}

	ctx := "context"
	version := uint32(3)
	expectedPbBlock := &pb.Block{
		Symbols: []string{"a", "b", "c", "d"},
		Facts: []*pb.Fact{
			{Predicate: pbPredicate},
		},
		Rules:   []*pb.Rule{pbRule},
		Checks:  []*pb.Check{{Queries: []*pb.Rule{pbRule}}},
		Context: &ctx,
		Version: proto.Uint32(version),
	}

	pbBlock, err := tokenBlockToProtoBlock(in)
	require.NoError(t, err)
	require.Equal(t, expectedPbBlock, pbBlock)

	out, err := protoBlockToTokenBlock(pbBlock)
	require.NoError(t, err)
	require.Equal(t, in, out)

	version = uint32(MaxSchemaVersion + 1)
	pbBlock.Version = proto.Uint32(version)
	_, err = protoBlockToTokenBlock(pbBlock)
	require.Error(t, err)
}

// The protobuf library does not check required fields of a message below a
// oneof. Unmarshal reads a token before its signatures are checked: it must
// refuse a block where such a field is missing without panicking.
func TestUnmarshalRejectsMissingRequiredFields(t *testing.T) {
	expression := func(ops ...*pb.Op) *pb.Block {
		return &pb.Block{
			Version: proto.Uint32(MaxSchemaVersion),
			Checks: []*pb.Check{{Queries: []*pb.Rule{{
				Head:        &pb.Predicate{Name: proto.Uint64(0)},
				Expressions: []*pb.Expression{{Ops: ops}},
			}}}},
		}
	}
	fact := func(term *pb.Term) *pb.Block {
		return &pb.Block{
			Version: proto.Uint32(MaxSchemaVersion),
			Facts:   []*pb.Fact{{Predicate: &pb.Predicate{Name: proto.Uint64(0), Terms: []*pb.Term{term}}}},
		}
	}
	value := &pb.Op{Content: &pb.Op_Value{Value: &pb.Term{Content: &pb.Term_Bool{Bool: true}}}}
	unary := &pb.Op{Content: &pb.Op_Unary{Unary: &pb.OpUnary{}}}
	binary := &pb.Op{Content: &pb.Op_Binary{Binary: &pb.OpBinary{}}}

	for name, block := range map[string]*pb.Block{
		"unary operation without a kind":  expression(value, unary),
		"binary operation without a kind": expression(value, value, binary),
		"operation without content":       expression(value, &pb.Op{}),
		"value without content":           expression(&pb.Op{Content: &pb.Op_Value{Value: &pb.Term{}}}),
		"set element without content":     fact(&pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{{}}}}}),
	} {
		t.Run(name, func(t *testing.T) {
			options := proto.MarshalOptions{AllowPartial: true}
			marshalled, err := options.Marshal(block)
			if err != nil {
				t.Fatalf("marshal block: %v", err)
			}
			token, err := options.Marshal(&pb.Biscuit{
				Authority: &pb.SignedBlock{
					Block:     marshalled,
					NextKey:   &pb.PublicKey{Algorithm: pb.PublicKey_Ed25519.Enum(), Key: make([]byte, 32)},
					Signature: make([]byte, 64),
				},
				Proof: &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: make([]byte, 32)}},
			})
			if err != nil {
				t.Fatalf("marshal token: %v", err)
			}

			if _, err = Unmarshal(token); err == nil {
				t.Fatalf("Unmarshal(%s): expected error, got nil", name)
			}
		})
	}
}

// A string that is not valid UTF-8 is refused in blocks and saved policies,
// matching biscuit-rust.
func TestBlockConvertRefusesInvalidUTF8(t *testing.T) {
	if _, err := protoBlockToTokenBlock(&pb.Block{Version: proto.Uint32(3), Symbols: []string{"abc", "a\xff"}}); err == nil || !strings.Contains(err.Error(), "a symbol is not valid UTF-8") {
		t.Fatalf("protoBlockToTokenBlock(bad symbol) = %v, want invalid UTF-8 symbol error", err)
	}
	if _, err := protoBlockToTokenBlock(&pb.Block{Version: proto.Uint32(3), Context: proto.String("a\xff")}); err == nil || !strings.Contains(err.Error(), "the context is not valid UTF-8") {
		t.Fatalf("protoBlockToTokenBlock(bad context) = %v, want invalid UTF-8 context error", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	builder := NewBuilder(priv)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "resource", IDs: []Term{String("a\xff")}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	if _, err := builder.Build(); err == nil || !strings.Contains(err.Error(), "a symbol is not valid UTF-8") {
		t.Fatalf("Build(bad symbol) = %v, want invalid UTF-8 symbol error", err)
	}

	ctxBuilder := NewBuilder(priv)
	ctxBuilder.SetContext("a\xff")
	if _, err := ctxBuilder.Build(); err == nil || !strings.Contains(err.Error(), "the context is not valid UTF-8") {
		t.Fatalf("Build(bad context) = %v, want invalid UTF-8 context error", err)
	}
	ctxBuilder.SetContext("valid")
	tok, err := ctxBuilder.Build()
	if err != nil {
		t.Fatalf("Build(valid context) = %v", err)
	}

	block := tok.CreateBlock()
	if err := block.AddFact(Fact{Predicate{Name: "tag", IDs: []Term{String("a\xff")}}}); err != nil {
		t.Fatalf("block.AddFact: %v", err)
	}
	if _, err := tok.Append(rand.Reader, block.Build()); err == nil || !strings.Contains(err.Error(), "a symbol is not valid UTF-8") {
		t.Fatalf("Append(bad symbol) = %v, want invalid UTF-8 symbol error", err)
	}

	ctxBlock := tok.CreateBlock()
	ctxBlock.SetContext("a\xff")
	if _, err := tok.Append(rand.Reader, ctxBlock.Build()); err == nil || !strings.Contains(err.Error(), "the context is not valid UTF-8") {
		t.Fatalf("Append(bad context) = %v, want invalid UTF-8 context error", err)
	}

	auth, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	auth.AddFact(Fact{Predicate{Name: "resource", IDs: []Term{String("a\xff")}}})
	if _, err := auth.SerializePolicies(); err == nil || !strings.Contains(err.Error(), "a symbol is not valid UTF-8") {
		t.Fatalf("SerializePolicies(bad symbol) = %v, want invalid UTF-8 symbol error", err)
	}

	rawPolicies, err := proto.Marshal(&pb.AuthorizerPolicies{
		Version: proto.Uint32(MaxSchemaVersion),
		Symbols: []string{"a\xff"},
	})
	if err != nil {
		t.Fatalf("marshal policies: %v", err)
	}
	auth2, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	if err := auth2.LoadPolicies(rawPolicies); err == nil || !strings.Contains(err.Error(), "a symbol is not valid UTF-8") {
		t.Fatalf("LoadPolicies(bad symbol) = %v, want invalid UTF-8 symbol error", err)
	}
}

func TestCollectionVariablesRejectedInConverters(t *testing.T) {
	tokenCases := []struct {
		name string
		term datalog.Term
	}{
		{name: "array with variable", term: datalog.Array{datalog.Variable(1)}},
		{name: "nested array with variable", term: datalog.Array{datalog.Array{datalog.Variable(1)}}},
		{name: "map with variable value", term: datalog.NewMap(datalog.MapEntry{Key: datalog.Integer(1), Value: datalog.Variable(1)})},
	}
	for _, tc := range tokenCases {
		t.Run("to_proto/"+tc.name, func(t *testing.T) {
			if _, err := tokenIDToProtoIDV2(tc.term); err == nil {
				t.Fatalf("tokenIDToProtoIDV2(%v) succeeded, want error", tc.term)
			}
		})
	}

	protoCases := []struct {
		name string
		term *pb.Term
	}{
		{
			name: "array with variable",
			term: &pb.Term{Content: &pb.Term_Array{Array: &pb.Array{Array: []*pb.Term{
				{Content: &pb.Term_Variable{Variable: 1}},
			}}}},
		},
		{
			name: "map with variable value",
			term: &pb.Term{Content: &pb.Term_Map{Map: &pb.Map{Entries: []*pb.MapEntry{
				{
					Key:   &pb.MapKey{Content: &pb.MapKey_Integer{Integer: 1}},
					Value: &pb.Term{Content: &pb.Term_Variable{Variable: 1}},
				},
			}}}},
		},
	}
	for _, tc := range protoCases {
		t.Run("from_proto/"+tc.name, func(t *testing.T) {
			if _, err := protoIDToTokenIDV2(tc.term); err == nil {
				t.Fatalf("protoIDToTokenIDV2(%s) succeeded, want error", tc.name)
			}
		})
	}
}
